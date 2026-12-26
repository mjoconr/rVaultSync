//! `rvault-sync-server admin` (alias `tui`): interactive SSH terminal UI.
//!
//! Reads and writes the same SQLite database as the running server (WAL mode,
//! 5 s busy timeout), so every change applies to the server's next request.
//! The terminal is always restored — on normal exit, on error (Drop guard)
//! and on panic (ratatui's panic hook) — so an SSH session is never left in
//! raw mode / the alternate screen.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Flex, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap,
};
use ratatui::Frame;
use rusqlite::Connection;
use rvault_sync_server::invite::{normalize_url, InvitePayload};
use rvault_sync_server::store::{self, fmt_bytes, fmt_ts, valid_id, TokenInfo, VaultInfo};
use zeroize::Zeroizing;

/// Auto-refresh interval while idle (picks up syncs / "last used" changes).
const REFRESH: Duration = Duration::from_secs(5);

/// Restores the terminal when dropped (normal return *and* `?` early-exit).
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

/// `public_url` pre-fills the invite form (from `RVAULT_SYNC_PUBLIC_URL`; may be empty).
pub fn run(conn: Connection, db_path: &Path, public_url: String) -> std::io::Result<()> {
    let mut app = App::new(conn, db_path.display().to_string());
    app.public_url = public_url;
    // `ratatui::init` enters raw mode + the alternate screen and installs a
    // panic hook that restores the terminal before the panic message prints.
    let mut terminal = ratatui::init();
    let _guard = TerminalGuard;
    while !app.quit {
        terminal.draw(|f| app.draw(f))?;
        if event::poll(REFRESH)? {
            if let Event::Key(k) = event::read()? {
                if k.kind == KeyEventKind::Press {
                    app.handle_key(k);
                }
            }
        } else if matches!(app.mode, Mode::Normal) {
            app.reload();
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pane {
    Vaults,
    Tokens,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Field {
    Vault,
    Label,
}

struct Form {
    vault: String,
    label: String,
    field: Field,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MetaField {
    App,
    Note,
}

/// Editing a vault's non-secret `app` tag and `note`.
struct MetaForm {
    vault_id: String,
    app: String,
    note: String,
    field: MetaField,
}

enum Confirm {
    Revoke { token_id: String, vault_id: String },
    Rotate { vault_id: String },
    Delete { vault_id: String, typed: String },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InviteField {
    Url,
    App,
    Label,
}

/// "New invite" form: server URL, optional app, optional label/note.
struct InviteForm {
    url: String,
    app: String,
    label: String,
    field: InviteField,
    error: Option<String>,
}

struct Shown {
    /// Set for an invite: the full `rvault-invite:v1:…` code (copied by `c`
    /// instead of the bare token).
    code: Option<Zeroizing<String>>,
    token: Zeroizing<String>,
    token_id: String,
    vault_id: String,
    label: String,
    revoked: Option<usize>,
    /// Set once the user pressed `c` (token sent to their clipboard via OSC 52).
    copied: bool,
}

enum Mode {
    Normal,
    Input(Form),
    Meta(MetaForm),
    Invite(InviteForm),
    Confirm(Confirm),
    Show(Shown),
}

struct App {
    conn: Connection,
    db_path: String,
    /// Default server URL for new invites.
    public_url: String,
    vaults: Vec<VaultInfo>,
    tokens: Vec<TokenInfo>,
    active_total: i64,
    vault_state: TableState,
    token_state: TableState,
    focus: Pane,
    mode: Mode,
    status: Option<(String, bool)>,
    quit: bool,
}

fn opt_ts(t: Option<i64>) -> String {
    t.map_or_else(|| "-".into(), short_ts)
}

/// `YYYY-MM-DD HH:MM` (UTC; the header says so).
fn short_ts(ms: i64) -> String {
    fmt_ts(ms).trim_end_matches(" UTC").to_string()
}

impl App {
    fn new(conn: Connection, db_path: String) -> Self {
        let mut app = Self {
            conn,
            db_path,
            public_url: String::new(),
            vaults: Vec::new(),
            tokens: Vec::new(),
            active_total: 0,
            vault_state: TableState::default(),
            token_state: TableState::default(),
            focus: Pane::Vaults,
            mode: Mode::Normal,
            status: None,
            quit: false,
        };
        app.reload();
        app
    }

    fn selected_vault(&self) -> Option<&VaultInfo> {
        self.vault_state.selected().and_then(|i| self.vaults.get(i))
    }

    fn selected_token(&self) -> Option<&TokenInfo> {
        self.token_state.selected().and_then(|i| self.tokens.get(i))
    }

    fn set_ok(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), false));
    }

    fn set_err(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), true));
    }

    /// Re-read everything from SQLite, keeping the selection by id.
    fn reload(&mut self) {
        let keep_vault = self.selected_vault().map(|v| v.vault_id.clone());
        let keep_token = self.selected_token().map(|t| t.id.clone());
        match store::list_vaults(&self.conn) {
            Ok(v) => self.vaults = v,
            Err(e) => self.set_err(format!("reload failed: {e}")),
        }
        self.active_total = store::active_token_count(&self.conn).unwrap_or(0);
        let idx = keep_vault
            .and_then(|id| self.vaults.iter().position(|v| v.vault_id == id))
            .or(if self.vaults.is_empty() {
                None
            } else {
                Some(0)
            })
            .map(|i| i.min(self.vaults.len().saturating_sub(1)));
        self.vault_state.select(idx);
        self.reload_tokens(keep_token);
    }

    fn reload_tokens(&mut self, keep: Option<String>) {
        self.tokens = match self.selected_vault().map(|v| v.vault_id.clone()) {
            Some(v) => store::list_tokens(&self.conn, Some(&v)).unwrap_or_default(),
            None => Vec::new(),
        };
        let idx = keep
            .and_then(|id| self.tokens.iter().position(|t| t.id == id))
            .or(if self.tokens.is_empty() {
                None
            } else {
                Some(0)
            });
        self.token_state.select(idx);
    }

    fn select_vault(&mut self, vault_id: &str) {
        if let Some(i) = self.vaults.iter().position(|v| v.vault_id == vault_id) {
            self.vault_state.select(Some(i));
            self.reload_tokens(None);
        }
    }

    fn move_sel(&mut self, delta: isize) {
        let (state, len) = match self.focus {
            Pane::Vaults => (&mut self.vault_state, self.vaults.len()),
            Pane::Tokens => (&mut self.token_state, self.tokens.len()),
        };
        if len == 0 {
            return;
        }
        let cur = state.selected().unwrap_or(0);
        let next = cur.saturating_add_signed(delta).min(len - 1);
        state.select(Some(next));
        if self.focus == Pane::Vaults {
            self.reload_tokens(None);
        }
    }

    fn handle_key(&mut self, k: KeyEvent) {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        match std::mem::replace(&mut self.mode, Mode::Normal) {
            Mode::Normal => self.key_normal(k),
            Mode::Input(f) => self.key_input(f, k),
            Mode::Meta(m) => self.key_meta(m, k),
            Mode::Invite(f) => self.key_invite(f, k),
            Mode::Confirm(c) => self.key_confirm(c, k),
            Mode::Show(s) => {
                if matches!(k.code, KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q')) {
                    // Dropping `s` zeroizes the token.
                    drop(s);
                    self.set_ok("secret hidden — it cannot be shown again");
                } else {
                    let mut s = s;
                    if matches!(k.code, KeyCode::Char('c' | 'C'))
                        && !k.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        copy_to_clipboard(s.code.as_deref().unwrap_or(&s.token));
                        s.copied = true;
                    }
                    self.mode = Mode::Show(s);
                }
            }
        }
    }

    fn key_normal(&mut self, k: KeyEvent) {
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right => {
                self.focus = match self.focus {
                    Pane::Vaults => Pane::Tokens,
                    Pane::Tokens => Pane::Vaults,
                };
            }
            KeyCode::Char('R') => {
                self.reload();
                self.set_ok("refreshed");
            }
            KeyCode::Char('n') => {
                let vault = self
                    .selected_vault()
                    .map(|v| v.vault_id.clone())
                    .unwrap_or_default();
                let field = if vault.is_empty() {
                    Field::Vault
                } else {
                    Field::Label
                };
                self.mode = Mode::Input(Form {
                    vault,
                    label: String::new(),
                    field,
                });
            }
            KeyCode::Char('i') => {
                self.mode = Mode::Invite(InviteForm {
                    url: self.public_url.clone(),
                    app: String::new(),
                    label: String::new(),
                    field: InviteField::Url,
                    error: None,
                });
            }
            KeyCode::Char('a') => {
                self.mode = Mode::Input(Form {
                    vault: String::new(),
                    label: String::new(),
                    field: Field::Vault,
                });
            }
            KeyCode::Char('r') => match self.selected_vault() {
                Some(v) => {
                    self.mode = Mode::Confirm(Confirm::Rotate {
                        vault_id: v.vault_id.clone(),
                    });
                }
                None => self.set_err("no vault selected"),
            },
            KeyCode::Char('x') => {
                if self.focus != Pane::Tokens {
                    self.set_err("press Tab to select a token first");
                } else {
                    match self.selected_token() {
                        Some(t) if t.is_active() => {
                            self.mode = Mode::Confirm(Confirm::Revoke {
                                token_id: t.id.clone(),
                                vault_id: t.vault_id.clone(),
                            });
                        }
                        Some(_) => self.set_err("token is already revoked"),
                        None => self.set_err("no token selected"),
                    }
                }
            }
            KeyCode::Char('e') => match self.selected_vault() {
                Some(v) => {
                    self.mode = Mode::Meta(MetaForm {
                        vault_id: v.vault_id.clone(),
                        app: v.app.clone(),
                        note: v.note.clone(),
                        field: MetaField::App,
                    });
                }
                None => self.set_err("no vault selected"),
            },
            KeyCode::Char('d') => match self.selected_vault() {
                Some(v) => {
                    self.mode = Mode::Confirm(Confirm::Delete {
                        vault_id: v.vault_id.clone(),
                        typed: String::new(),
                    });
                }
                None => self.set_err("no vault selected"),
            },
            _ => {}
        }
    }

    fn key_input(&mut self, mut f: Form, k: KeyEvent) {
        let buf = match f.field {
            Field::Vault => &mut f.vault,
            Field::Label => &mut f.label,
        };
        match k.code {
            KeyCode::Esc => {
                self.set_ok("cancelled");
                return;
            }
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down => {
                f.field = match f.field {
                    Field::Vault => Field::Label,
                    Field::Label => Field::Vault,
                };
            }
            KeyCode::Backspace => {
                buf.pop();
            }
            KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => buf.clear(),
            KeyCode::Char(c) => {
                let ok = match f.field {
                    Field::Vault => {
                        (c.is_ascii_alphanumeric() || c == '-' || c == '_') && buf.len() < 128
                    }
                    Field::Label => !c.is_control() && buf.chars().count() < 64,
                };
                if ok {
                    buf.push(c);
                }
            }
            KeyCode::Enter => {
                if f.field == Field::Vault {
                    if valid_id(&f.vault) {
                        f.field = Field::Label;
                    }
                } else if !valid_id(&f.vault) {
                    f.field = Field::Vault;
                } else {
                    match store::create_token(&self.conn, &f.vault, &f.label) {
                        Ok(new) => {
                            self.reload();
                            self.select_vault(&new.info.vault_id);
                            self.mode = Mode::Show(Shown {
                                token_id: new.info.id.clone(),
                                vault_id: new.info.vault_id.clone(),
                                label: new.info.label.clone(),
                                token: new.token,
                                revoked: None,
                                copied: false,
                                code: None,
                            });
                        }
                        Err(e) => self.set_err(e.to_string()),
                    }
                    return;
                }
            }
            _ => {}
        }
        self.mode = Mode::Input(f);
    }

    fn key_invite(&mut self, mut f: InviteForm, k: KeyEvent) {
        let next = |field| match field {
            InviteField::Url => InviteField::App,
            InviteField::App => InviteField::Label,
            InviteField::Label => InviteField::Url,
        };
        let buf = match f.field {
            InviteField::Url => &mut f.url,
            InviteField::App => &mut f.app,
            InviteField::Label => &mut f.label,
        };
        match k.code {
            KeyCode::Esc => {
                self.set_ok("cancelled");
                return;
            }
            KeyCode::Tab | KeyCode::Down => f.field = next(f.field),
            KeyCode::BackTab | KeyCode::Up => f.field = next(next(f.field)),
            KeyCode::Backspace => {
                buf.pop();
            }
            KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => buf.clear(),
            KeyCode::Char(c) => {
                let ok = match f.field {
                    InviteField::Url => !c.is_whitespace() && !c.is_control() && buf.len() < 200,
                    InviteField::App => {
                        (c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                            && buf.chars().count() < store::MAX_APP_LEN
                    }
                    InviteField::Label => {
                        !c.is_control() && buf.chars().count() < store::MAX_NOTE_LEN
                    }
                };
                if ok {
                    buf.push(c);
                }
            }
            KeyCode::Enter if f.field != InviteField::Label => f.field = next(f.field),
            KeyCode::Enter => {
                match self.mint_invite(&f) {
                    Ok(shown) => self.mode = Mode::Show(shown),
                    Err(e) => {
                        f.error = Some(e);
                        self.mode = Mode::Invite(f);
                    }
                }
                return;
            }
            _ => {}
        }
        f.error = None;
        self.mode = Mode::Invite(f);
    }

    /// Validate the form, mint the vault + token and build the invite modal.
    fn mint_invite(&mut self, f: &InviteForm) -> Result<Shown, String> {
        let url = normalize_url(&f.url).map_err(|e| e.to_string())?;
        let (vault_id, token, token_id) =
            store::create_invite(&mut self.conn, Some(&f.app), Some(&f.label))
                .map_err(|e| e.to_string())?;
        let payload = InvitePayload::new(&url, &vault_id, &token, Some(&f.app), Some(&f.label))
            .map_err(|e| e.to_string())?;
        self.reload();
        self.select_vault(&vault_id);
        Ok(Shown {
            code: Some(Zeroizing::new(payload.encode())),
            token,
            token_id,
            vault_id,
            label: f.label.trim().to_string(),
            revoked: None,
            copied: false,
        })
    }

    fn key_meta(&mut self, mut m: MetaForm, k: KeyEvent) {
        let buf = match m.field {
            MetaField::App => &mut m.app,
            MetaField::Note => &mut m.note,
        };
        match k.code {
            KeyCode::Esc => {
                self.set_ok("cancelled");
                return;
            }
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down => {
                m.field = match m.field {
                    MetaField::App => MetaField::Note,
                    MetaField::Note => MetaField::App,
                };
            }
            KeyCode::Backspace => {
                buf.pop();
            }
            KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => buf.clear(),
            KeyCode::Char(c) => {
                let ok = match m.field {
                    MetaField::App => {
                        (c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                            && buf.chars().count() < store::MAX_APP_LEN
                    }
                    MetaField::Note => !c.is_control() && buf.chars().count() < store::MAX_NOTE_LEN,
                };
                if ok {
                    buf.push(c);
                }
            }
            KeyCode::Enter if m.field == MetaField::App => m.field = MetaField::Note,
            KeyCode::Enter => {
                match store::set_vault_meta(&self.conn, &m.vault_id, Some(&m.app), Some(&m.note)) {
                    Ok((app, _)) => {
                        self.reload();
                        self.select_vault(&m.vault_id);
                        self.set_ok(format!(
                            "vault {}: app {} — saved",
                            m.vault_id,
                            if app.is_empty() { "-" } else { &app }
                        ));
                    }
                    Err(e) => self.set_err(e.to_string()),
                }
                return;
            }
            _ => {}
        }
        self.mode = Mode::Meta(m);
    }

    fn key_confirm(&mut self, c: Confirm, k: KeyEvent) {
        match c {
            Confirm::Delete {
                vault_id,
                mut typed,
            } => match k.code {
                KeyCode::Esc => self.set_ok("cancelled"),
                KeyCode::Enter if typed == "delete" => {
                    match store::delete_vault(&mut self.conn, &vault_id) {
                        Ok((e, t)) => {
                            self.reload();
                            self.set_ok(format!(
                                "deleted vault {vault_id}: {e} record(s), {t} token(s)"
                            ));
                        }
                        Err(e) => self.set_err(e.to_string()),
                    }
                }
                KeyCode::Backspace => {
                    typed.pop();
                    self.mode = Mode::Confirm(Confirm::Delete { vault_id, typed });
                }
                KeyCode::Char(ch) if typed.len() < 16 => {
                    typed.push(ch);
                    self.mode = Mode::Confirm(Confirm::Delete { vault_id, typed });
                }
                _ => self.mode = Mode::Confirm(Confirm::Delete { vault_id, typed }),
            },
            other => match k.code {
                KeyCode::Char('y' | 'Y') => self.confirmed(other),
                KeyCode::Char('n' | 'N') | KeyCode::Esc => self.set_ok("cancelled"),
                _ => self.mode = Mode::Confirm(other),
            },
        }
    }

    fn confirmed(&mut self, c: Confirm) {
        match c {
            Confirm::Revoke { token_id, vault_id } => {
                match store::revoke_token(&self.conn, &token_id) {
                    Ok(_) => {
                        self.reload();
                        self.set_ok(format!(
                            "revoked token {token_id} for vault {vault_id} — effective immediately"
                        ));
                    }
                    Err(e) => self.set_err(e.to_string()),
                }
            }
            Confirm::Rotate { vault_id } => {
                match store::rotate_token(&mut self.conn, &vault_id, None) {
                    Ok((new, revoked)) => {
                        self.reload();
                        self.select_vault(&vault_id);
                        self.mode = Mode::Show(Shown {
                            token_id: new.info.id.clone(),
                            vault_id: new.info.vault_id.clone(),
                            label: new.info.label.clone(),
                            token: new.token,
                            revoked: Some(revoked),
                            copied: false,
                            code: None,
                        });
                    }
                    Err(e) => self.set_err(e.to_string()),
                }
            }
            Confirm::Delete { .. } => {}
        }
    }

    // ------------------------------------------------------------------ draw

    fn draw(&mut self, f: &mut Frame<'_>) {
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(4),
            Constraint::Min(6),
            Constraint::Length(1),
        ])
        .areas(f.area());
        self.draw_header(f, header);
        // Side by side when there's room for full UUIDs + dates, else stacked.
        let [left, right] = if body.width >= 150 {
            Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(body)
        } else {
            Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(body)
        };
        self.draw_vaults(f, left);
        self.draw_tokens(f, right);
        let status = match &self.status {
            Some((m, true)) => {
                Line::from(Span::styled(format!(" ✗ {m}"), Style::new().fg(Color::Red)))
            }
            Some((m, false)) => Line::from(Span::styled(
                format!(" ✓ {m}"),
                Style::new().fg(Color::Green),
            )),
            None => Line::from(
                " Changes apply to the running server immediately — no restart needed.".dark_gray(),
            ),
        };
        f.render_widget(Paragraph::new(status), footer);
        match &self.mode {
            Mode::Normal => {}
            Mode::Input(form) => draw_form(f, form),
            Mode::Meta(m) => draw_meta(f, m),
            Mode::Invite(i) => draw_invite_form(f, i),
            Mode::Confirm(c) => draw_confirm(f, c),
            Mode::Show(s) => draw_shown(f, s),
        }
    }

    fn draw_header(&self, f: &mut Frame<'_>, area: Rect) {
        let lines = vec![
            Line::from(vec![
                Span::styled("rVault Sync Server Admin", Style::new().bold().fg(Color::Cyan)),
                Span::raw(format!(
                    "  ·  v{}  ·  DB {}  ·  {} vault(s)  ·  {} active token(s)  ·  times UTC",
                    env!("CARGO_PKG_VERSION"),
                    self.db_path,
                    self.vaults.len(),
                    self.active_total
                )),
            ]),
            Line::from(
                "↑↓/jk move  Tab pane  n new token  a new vault+token  i new invite  e edit app/note  r rotate  x revoke  d delete vault  R refresh  q quit"
                    .dark_gray(),
            ),
        ];
        f.render_widget(
            Paragraph::new(lines).block(Block::bordered().border_type(BorderType::Rounded)),
            area,
        );
    }

    fn pane_block(&self, title: String, pane: Pane) -> Block<'static> {
        let focused = self.focus == pane && matches!(self.mode, Mode::Normal);
        Block::bordered().title(title).border_style(if focused {
            Style::new().fg(Color::Cyan)
        } else {
            Style::new().fg(Color::DarkGray)
        })
    }

    fn draw_vaults(&mut self, f: &mut Frame<'_>, area: Rect) {
        let rows: Vec<Row> = self
            .vaults
            .iter()
            .map(|v| {
                Row::new(vec![
                    Cell::from(v.vault_id.clone()),
                    app_badge(&v.app),
                    Cell::from(v.active_records.to_string()),
                    Cell::from(fmt_bytes(v.bytes)),
                    Cell::from(opt_ts(v.last_updated)),
                    Cell::from(v.active_tokens.to_string()).style(if v.active_tokens == 0 {
                        Style::new().fg(Color::Yellow)
                    } else {
                        Style::new()
                    }),
                    Cell::from(v.note.clone()).style(Style::new().fg(Color::Gray)),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Min(20),
                Constraint::Length(12),
                Constraint::Length(7),
                Constraint::Length(10),
                Constraint::Length(16),
                Constraint::Length(6),
                Constraint::Min(8),
            ],
        )
        .header(
            Row::new([
                "Vault ID",
                "App",
                "Records",
                "Size",
                "Last sync",
                "Tokens",
                "Note",
            ])
            .bold(),
        )
        .block(self.pane_block(format!(" Vaults ({}) ", self.vaults.len()), Pane::Vaults))
        .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
        if self.vaults.is_empty() {
            f.render_widget(
                Paragraph::new("No vaults yet. Press `a` to issue a token for a vault ID (shown in the app's sync settings).")
                    .wrap(Wrap { trim: true })
                    .block(self.pane_block(" Vaults (0) ".into(), Pane::Vaults)),
                area,
            );
        } else {
            f.render_stateful_widget(table, area, &mut self.vault_state);
        }
    }

    fn draw_tokens(&mut self, f: &mut Frame<'_>, area: Rect) {
        let title = match self.selected_vault() {
            Some(v) => {
                let mut t = format!(" Tokens · {}", v.vault_id);
                if !v.app.is_empty() {
                    t.push_str(&format!(" · {}", v.app));
                }
                if !v.note.is_empty() {
                    t.push_str(&format!(" · {}", v.note));
                }
                t.push(' ');
                t
            }
            None => " Tokens ".into(),
        };
        let rows: Vec<Row> = self
            .tokens
            .iter()
            .map(|t| {
                let (status, style) = if t.is_active() {
                    ("ACTIVE", Style::new().fg(Color::Green))
                } else {
                    ("REVOKED", Style::new().fg(Color::DarkGray))
                };
                Row::new(vec![
                    Cell::from(t.id.clone()),
                    Cell::from(t.role.as_str().to_string()),
                    Cell::from(t.label.clone()),
                    Cell::from(short_ts(t.created_at)),
                    Cell::from(opt_ts(t.last_used_at)),
                    Cell::from(status).style(style),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Length(16),
                Constraint::Length(7),
                Constraint::Min(8),
                Constraint::Length(16),
                Constraint::Length(16),
                Constraint::Length(7),
            ],
        )
        .header(
            Row::new([
                "Token ID",
                "Role",
                "Label",
                "Created",
                "Last used",
                "Status",
            ])
            .bold(),
        )
        .block(self.pane_block(title, Pane::Tokens))
        .row_highlight_style(if self.focus == Pane::Tokens {
            Style::new().add_modifier(Modifier::REVERSED)
        } else {
            Style::new()
        })
        .highlight_symbol(if self.focus == Pane::Tokens {
            "▶ "
        } else {
            "  "
        });
        f.render_stateful_widget(table, area, &mut self.token_state);
    }
}

/// OSC 52 "set clipboard" escape sequence for `token`. Inside tmux the
/// sequence is wrapped in a DCS passthrough (tmux needs `allow-passthrough`).
fn osc52_sequence(token: &str, tmux: bool) -> Zeroizing<String> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(token.as_bytes());
    Zeroizing::new(if tmux {
        format!("\x1bPtmux;\x1b\x1b]52;c;{b64}\x07\x1b\\")
    } else {
        format!("\x1b]52;c;{b64}\x07")
    })
}

/// Ask the terminal at the other end of the SSH session to put `token` on the
/// user's local clipboard (OSC 52). Best effort: terminals that don't support
/// it silently ignore the sequence.
fn copy_to_clipboard(token: &str) {
    let seq = osc52_sequence(token, std::env::var_os("TMUX").is_some());
    // Skipped under `cargo test` so test runs don't spray escapes at the terminal.
    if !cfg!(test) {
        let mut out = std::io::stdout();
        let _ = out.write_all(seq.as_bytes());
        let _ = out.flush();
    }
}

/// Colour-coded app tag (stable colour per app name).
fn app_badge(app: &str) -> Cell<'static> {
    if app.is_empty() {
        return Cell::from("-").style(Style::new().fg(Color::DarkGray));
    }
    let color = match app.to_ascii_lowercase().as_str() {
        "rcontact" => Color::Magenta,
        "rvaultwiki" => Color::Blue,
        other => {
            const PALETTE: [Color; 4] = [Color::Green, Color::Yellow, Color::Cyan, Color::LightRed];
            let h = other
                .bytes()
                .fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(b.into()));
            PALETTE[h % PALETTE.len()]
        }
    };
    Cell::from(format!("[{app}]")).style(Style::new().fg(color).bold())
}

fn popup(f: &mut Frame<'_>, width: u16, height: u16, title: &str, color: Color) -> Rect {
    let area = f.area();
    let [v] = Layout::vertical([Constraint::Length(height.min(area.height))])
        .flex(Flex::Center)
        .areas(area);
    let [r] = Layout::horizontal([Constraint::Length(width.min(area.width))])
        .flex(Flex::Center)
        .areas(v);
    f.render_widget(Clear, r);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::new().fg(color))
        .title(format!(" {title} "));
    let inner = block.inner(r);
    f.render_widget(block, r);
    inner
}

fn draw_form(f: &mut Frame<'_>, form: &Form) {
    let inner = popup(f, 80, 11, "New token", Color::Cyan);
    let field = |name: &str, val: &str, active: bool, ok: bool| {
        let style = match (active, ok) {
            (_, false) => Style::new().fg(Color::Red),
            (true, true) => Style::new().fg(Color::Yellow).bold(),
            (false, true) => Style::new(),
        };
        Line::from(vec![
            Span::raw(format!("{name:<10}")),
            Span::styled(format!("{val}{}", if active { "▏" } else { "" }), style),
        ])
    };
    let vault_ok = form.vault.is_empty() || valid_id(&form.vault);
    let lines = vec![
        field(
            "Vault ID",
            &form.vault,
            form.field == Field::Vault,
            vault_ok,
        ),
        field("Label", &form.label, form.field == Field::Label, true),
        Line::raw(""),
        Line::from(
            "Vault ID: from the app's sync settings. Label: optional, e.g. \"Laptop\".".dark_gray(),
        ),
        Line::from(
            "Enter next/create  ·  Tab switch field  ·  Ctrl-U clear  ·  Esc cancel".dark_gray(),
        ),
    ];
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_meta(f: &mut Frame<'_>, m: &MetaForm) {
    let inner = popup(f, 84, 10, "Edit vault app / note", Color::Cyan);
    let field = |name: &str, val: &str, active: bool| {
        let style = if active {
            Style::new().fg(Color::Yellow).bold()
        } else {
            Style::new()
        };
        Line::from(vec![
            Span::raw(format!("{name:<10}")),
            Span::styled(format!("{val}{}", if active { "▏" } else { "" }), style),
        ])
    };
    let lines = vec![
        Line::raw(format!("Vault {}", m.vault_id)),
        field("App", &m.app, m.field == MetaField::App),
        field("Note", &m.note, m.field == MetaField::Note),
        Line::raw(""),
        Line::from(
            "App: e.g. rContact, rVaultWiki. Both are non-secret labels for you only.".dark_gray(),
        ),
        Line::from(
            "Enter next/save  ·  Tab switch field  ·  Ctrl-U clear  ·  Esc cancel".dark_gray(),
        ),
    ];
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_invite_form(f: &mut Frame<'_>, form: &InviteForm) {
    let inner = popup(f, 90, 13, "New invite", Color::Cyan);
    let field = |name: &str, val: &str, active: bool| {
        let style = if active {
            Style::new().fg(Color::Yellow).bold()
        } else {
            Style::new()
        };
        Line::from(vec![
            Span::raw(format!("{name:<10}")),
            Span::styled(format!("{val}{}", if active { "▏" } else { "" }), style),
        ])
    };
    let mut lines = vec![
        field("Server URL", &form.url, form.field == InviteField::Url),
        field("App", &form.app, form.field == InviteField::App),
        field("Label", &form.label, form.field == InviteField::Label),
        Line::raw(""),
        Line::from(
            "URL: public https address of this server. App: rcontact, rvaultwiki, … (optional)."
                .dark_gray(),
        ),
        Line::from("Label: who it is for, e.g. \"Brother\" (optional).".dark_gray()),
        Line::from(
            "Creates a NEW vault + token. Enter next/create  ·  Tab switch  ·  Esc cancel"
                .dark_gray(),
        ),
    ];
    if let Some(e) = &form.error {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!("✗ {e}"),
            Style::new().fg(Color::Red),
        )));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_confirm(f: &mut Frame<'_>, c: &Confirm) {
    let (title, lines) = match c {
        Confirm::Revoke { token_id, vault_id } => (
            "Revoke token",
            vec![
                Line::raw(format!("Revoke token {token_id} for vault {vault_id}?")),
                Line::raw("Devices using it are rejected from their next request."),
                Line::raw(""),
                Line::from("y revoke  ·  n / Esc cancel".bold()),
            ],
        ),
        Confirm::Rotate { vault_id } => (
            "Rotate token",
            vec![
                Line::raw(format!("Revoke ALL active tokens for vault {vault_id}")),
                Line::raw("and issue one new token (shown once)?"),
                Line::raw("Every device of this vault then needs the new token."),
                Line::from("y rotate  ·  n / Esc cancel".bold()),
            ],
        ),
        Confirm::Delete { vault_id, typed } => (
            "DELETE VAULT",
            vec![
                Line::raw(format!(
                    "Permanently delete vault {vault_id} from this server:"
                )),
                Line::raw("all of its encrypted records, tokens and app tag / note."),
                Line::raw("(Devices keep their local copy and could re-upload it.)"),
                Line::from(vec![
                    Span::raw("Type "),
                    Span::styled("delete", Style::new().bold()),
                    Span::raw(" and press Enter (Esc cancels): "),
                    Span::styled(format!("{typed}▏"), Style::new().fg(Color::Red).bold()),
                ]),
            ],
        ),
    };
    let inner = popup(f, 84, 8, title, Color::Red);
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_shown(f: &mut Frame<'_>, s: &Shown) {
    let invite = s.code.is_some();
    let inner = if invite {
        popup(f, 100, 20, "New invite code — shown ONCE", Color::Green)
    } else {
        popup(f, 84, 16, "New token — shown ONCE", Color::Green)
    };
    let mut lines = Vec::new();
    if let Some(n) = s.revoked {
        lines.push(Line::raw(format!("Revoked {n} previous token(s).")));
    }
    lines.push(Line::raw(format!(
        "Vault {}  ·  token id {}{}",
        s.vault_id,
        s.token_id,
        if s.label.is_empty() {
            String::new()
        } else {
            format!("  ·  {}", s.label)
        }
    )));
    lines.push(Line::raw(""));
    let secret = s.code.as_deref().unwrap_or(&s.token);
    lines.push(Line::from(Span::styled(
        secret.to_owned(),
        Style::new().fg(Color::Yellow).bold(),
    )));
    lines.push(Line::raw(""));
    if invite {
        lines.push(Line::raw(
            "Send this code to the person joining over a PRIVATE channel: it contains the",
        ));
        lines.push(Line::raw(
            "vault's bearer token. It holds no password or encryption key — they set their",
        ));
        lines.push(Line::raw(
            "own master password. Paste the code into the app to join this vault.",
        ));
        lines.push(Line::raw(
            "rVaultWiki / rContact: Settings → Sync. rCamMonitor: Settings → Shared.",
        ));
        lines.push(Line::raw(
            "Only the token's SHA-256 hash is stored: it can never be shown again.",
        ));
    } else {
        lines.push(Line::raw(
            "Select and copy it now. Only its SHA-256 hash is stored —",
        ));
        lines.push(Line::raw("it can never be shown again."));
        lines.push(Line::raw(
            "Enter it in the app's sync settings for this vault.",
        ));
        lines.push(Line::raw(
            "rVaultWiki / rContact main: Settings → Sync. Shared: Settings → Shared.",
        ));
    }
    lines.push(Line::raw("It is already active on the running server."));
    lines.push(Line::raw(""));
    lines.push(Line::from(if invite {
        "[c] Copy invite to clipboard   [Esc/Enter] Close (clears it from the screen)".bold()
    } else {
        "[c] Copy token to clipboard   [Esc/Enter] Close (clears it from the screen)".bold()
    }));
    lines.push(if s.copied {
        Line::from(Span::styled(
            "Copied to clipboard (OSC 52) — paste it into the app, then press Esc/Enter",
            Style::new().fg(Color::Green),
        ))
    } else {
        Line::from("Or select the text above with your mouse.".dark_gray())
    });
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use rvault_sync_server::open_memory_db;

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    fn typ(app: &mut App, s: &str) {
        for c in s.chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
    }

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn osc52_plain_and_tmux() {
        // base64("abc123") = "YWJjMTIz"
        assert_eq!(&**osc52_sequence("abc123", false), "\x1b]52;c;YWJjMTIz\x07");
        assert_eq!(
            &**osc52_sequence("abc123", true),
            "\x1bPtmux;\x1b\x1b]52;c;YWJjMTIz\x07\x1b\\"
        );
    }

    #[test]
    fn c_key_copies_and_keeps_modal_open() {
        let mut app = App::new(open_memory_db().unwrap(), "/tmp/x.sqlite".into());
        app.handle_key(key(KeyCode::Char('a')));
        typ(&mut app, "vault1");
        app.handle_key(key(KeyCode::Enter));
        typ(&mut app, "Phone");
        app.handle_key(key(KeyCode::Enter));
        let shot = screen(&mut app, 120, 30);
        assert!(shot.contains("[c] Copy token to clipboard"));
        assert!(shot.contains("[Esc/Enter] Close"));
        assert!(!shot.contains("Copied to clipboard"));
        app.handle_key(key(KeyCode::Char('c')));
        let Mode::Show(s) = &app.mode else {
            panic!("modal closed after c")
        };
        assert!(s.copied);
        let token = s.token.to_string();
        let shot = screen(&mut app, 120, 30);
        assert!(shot.contains("Copied to clipboard (OSC 52)"));
        assert!(shot.contains(&token), "token still on screen");
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(app.mode, Mode::Normal));
    }

    #[test]
    fn i_key_mints_invite_and_c_copies_code() {
        let mut app = App::new(open_memory_db().unwrap(), "/tmp/x.sqlite".into());
        app.public_url = "https://sync.example.com/".into();
        app.handle_key(key(KeyCode::Char('i')));
        assert!(screen(&mut app, 120, 30).contains("https://sync.example.com/"));
        // URL pre-filled: Enter, then app, Enter, then label, Enter.
        app.handle_key(key(KeyCode::Enter));
        typ(&mut app, "rcontact");
        app.handle_key(key(KeyCode::Enter));
        typ(&mut app, "Brother");
        app.handle_key(key(KeyCode::Enter));
        let Mode::Show(s) = &app.mode else {
            panic!("no invite modal")
        };
        let code = s.code.as_ref().expect("invite code").to_string();
        let p = InvitePayload::decode(&code).unwrap();
        assert_eq!(p.url, "https://sync.example.com");
        assert_eq!(p.token, *s.token);
        assert_eq!(p.app.as_deref(), Some("rcontact"));
        assert_eq!(p.label.as_deref(), Some("Brother"));
        assert_eq!(app.vaults.len(), 1);
        assert_eq!(app.vaults[0].vault_id, p.vault_id);
        assert_eq!(app.vaults[0].app, "rcontact");
        assert_eq!(app.vaults[0].note, "Brother");
        let shot = screen(&mut app, 140, 40);
        assert!(shot.contains("New invite code"));
        assert!(shot.contains("[c] Copy invite to clipboard"));
        assert!(shot.contains("rvault-invite:v1:"));
        assert!(!shot.contains("Copied to clipboard"));
        app.handle_key(key(KeyCode::Char('c')));
        let Mode::Show(s) = &app.mode else {
            panic!("modal closed after c")
        };
        assert!(s.copied);
        assert!(screen(&mut app, 140, 40).contains("Copied to clipboard (OSC 52)"));
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.mode, Mode::Normal));
    }

    #[test]
    fn invite_form_rejects_bad_url_and_keeps_editing() {
        let mut app = App::new(open_memory_db().unwrap(), "/tmp/x.sqlite".into());
        app.handle_key(key(KeyCode::Char('i')));
        // Empty URL (no RVAULT_SYNC_PUBLIC_URL): error, no vault created.
        for _ in 0..3 {
            app.handle_key(key(KeyCode::Enter));
        }
        assert!(matches!(app.mode, Mode::Invite(_)));
        assert!(screen(&mut app, 120, 30).contains("server URL is empty"));
        assert!(app.vaults.is_empty());
        // Fix it up: plain http:// to a public host is refused too.
        app.handle_key(key(KeyCode::Tab));
        app.handle_key(key(KeyCode::Tab));
        app.handle_key(key(KeyCode::Tab));
        typ(&mut app, "http://sync.example.com");
        for _ in 0..3 {
            app.handle_key(key(KeyCode::Enter));
        }
        assert!(matches!(app.mode, Mode::Invite(_)));
        assert!(app.vaults.is_empty());
        app.handle_key(key(KeyCode::Esc));
        assert!(matches!(app.mode, Mode::Normal));
    }

    #[test]
    fn create_rotate_revoke_delete_via_keys() {
        let mut app = App::new(open_memory_db().unwrap(), "/tmp/x.sqlite".into());
        assert!(screen(&mut app, 120, 30).contains("No vaults yet"));

        // a: new vault + token
        app.handle_key(key(KeyCode::Char('a')));
        typ(&mut app, "vault/one"); // '/' is filtered out
        app.handle_key(key(KeyCode::Enter));
        typ(&mut app, "Laptop");
        app.handle_key(key(KeyCode::Enter));
        let Mode::Show(s) = &app.mode else {
            panic!("token not shown")
        };
        let token = s.token.to_string();
        assert_eq!(token.len(), 64);
        assert_eq!(s.vault_id, "vaultone");
        let shot = screen(&mut app, 120, 30);
        assert!(shot.contains(&token), "token visible once");
        assert!(shot.contains("shown ONCE"));
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(app.mode, Mode::Normal));
        let shot = screen(&mut app, 120, 30);
        assert!(!shot.contains(&token), "token gone after closing");
        assert!(shot.contains("vaultone") && shot.contains("Laptop") && shot.contains("ACTIVE"));
        assert!(shot.contains("rVault Sync Server Admin"));

        // e: edit app + note → shown in the vault table and token pane title
        app.handle_key(key(KeyCode::Char('e')));
        typ(&mut app, "rContact");
        app.handle_key(key(KeyCode::Enter));
        typ(&mut app, "Family contacts");
        app.handle_key(key(KeyCode::Enter));
        assert!(matches!(app.mode, Mode::Normal));
        assert_eq!(app.vaults[0].app, "rContact");
        assert_eq!(app.vaults[0].note, "Family contacts");
        let shot = screen(&mut app, 200, 30);
        assert!(shot.contains("[rContact]"), "{shot}");
        assert!(shot.contains("Family contacts"));
        // Esc cancels an edit without saving; spaces aren't allowed in app tags.
        app.handle_key(key(KeyCode::Char('e')));
        typ(&mut app, " x");
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.vaults[0].app, "rContact");

        // r: rotate (y confirms) → old revoked, new shown, label kept
        app.handle_key(key(KeyCode::Char('r')));
        app.handle_key(key(KeyCode::Char('y')));
        let Mode::Show(s) = &app.mode else {
            panic!("rotate didn't show token")
        };
        assert_eq!(s.revoked, Some(1));
        assert_eq!(s.label, "Laptop");
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.tokens.len(), 2);
        assert_eq!(app.tokens.iter().filter(|t| t.is_active()).count(), 1);

        // x: revoke needs the token pane, then y
        app.handle_key(key(KeyCode::Char('x')));
        assert!(matches!(app.status, Some((_, true))));
        app.handle_key(key(KeyCode::Tab));
        app.handle_key(key(KeyCode::Char('x')));
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(app.active_total, 1, "n cancels");
        app.handle_key(key(KeyCode::Char('x')));
        app.handle_key(key(KeyCode::Char('y')));
        assert_eq!(app.active_total, 0);
        assert!(screen(&mut app, 160, 30).contains("REVOKED"));

        // n with a selected vault pre-fills it
        app.handle_key(key(KeyCode::Tab));
        app.handle_key(key(KeyCode::Char('n')));
        let Mode::Input(f) = &app.mode else { panic!() };
        assert_eq!(f.vault, "vaultone");
        assert_eq!(f.field, Field::Label);
        app.handle_key(key(KeyCode::Esc));

        // d: delete needs the word "delete"
        app.handle_key(key(KeyCode::Char('d')));
        typ(&mut app, "nope");
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.vaults.len(), 1);
        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Char('d')));
        typ(&mut app, "delete");
        app.handle_key(key(KeyCode::Enter));
        assert!(app.vaults.is_empty());

        app.handle_key(key(KeyCode::Char('q')));
        assert!(app.quit);
    }

    #[test]
    fn renders_on_small_terminals_without_panicking() {
        let mut app = App::new(open_memory_db().unwrap(), "db".into());
        store::create_token(&app.conn, "3f2b6c1e-0000-4000-8000-000000000000", "Phone").unwrap();
        app.reload();
        for (w, h) in [(20, 5), (80, 24), (200, 60)] {
            screen(&mut app, w, h);
            app.handle_key(key(KeyCode::Char('d')));
            screen(&mut app, w, h);
            app.handle_key(key(KeyCode::Esc));
        }
    }
}
