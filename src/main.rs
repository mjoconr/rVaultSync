//! `rvault-sync-server` binary.
//!
//! ```text
//! # Serve (default when no subcommand is given — what systemd runs):
//! rvault-sync-server --db /var/lib/rvault-sync/sync.sqlite --bind 127.0.0.1:8787
//!
//! # Administer over SSH (no web admin surface at all):
//! sudo -u rvault-sync rvault-sync-server admin
//! sudo -u rvault-sync rvault-sync-server token create <vault_id> --app rContact --label "Laptop"
//! sudo -u rvault-sync rvault-sync-server invite create --url https://sync.example.com --app rcontact
//! ```
//! Put it behind HTTPS (Caddy / nginx / Tailscale) — see README.
//!
//! Every `RVAULT_SYNC_*` variable falls back to the matching
//! `RCONTACT_SYNC_*` and then `RVAULTWIKI_SYNC_*` variable, so an existing
//! `rcontact-sync-server` / `rvaultwiki-sync-server` environment file keeps
//! working unchanged.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use rvault_sync_server::settings::{
    can_edit_env_file, default_env_file, env_assignment_value, read_env_file, set_env_assignment,
    write_env_file_atomic, TUNNEL_KEY,
};
use rvault_sync_server::tunnel::{
    load_public_identity, parse_bool, resolve_api_url, validate_route_name, TunnelConfig,
    TunnelRuntime,
};
use rvault_sync_server::{
    close_shared_db, open_db, open_existing_db, serve_proxy, serve_with_shutdown, store,
    AuthConfig, Limits,
};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

mod cli;
mod tui;

/// Default database for `serve` when neither `--db` nor `RVAULT_SYNC_DB` is set.
const SERVE_DEFAULT_DB: &str = "rvault-sync.sqlite";
/// Documented systemd database locations, newest layout first. The legacy
/// paths let admin commands find an in-place-upgraded database.
const SYSTEM_DBS: &[&str] = &[
    "/var/lib/rvault-sync/sync.sqlite",
    "/var/lib/rcontact/sync.sqlite",
    "/var/lib/rvaultwiki/sync.sqlite",
];
/// Documented systemd environment files, newest layout first.
const SYSTEM_ENVS: &[&str] = &[
    "/etc/rvault-sync/sync.env",
    "/etc/rcontact/sync.env",
    "/etc/rvaultwiki/sync.env",
];
/// Env var prefixes, in priority order.
const ENV_PREFIXES: &[&str] = &["RVAULT_SYNC_", "RCONTACT_SYNC_", "RVAULTWIKI_SYNC_"];
/// Settings that accept legacy-prefixed env vars.
const ENV_KEYS: &[&str] = &[
    "DB",
    "BIND",
    "TOKEN",
    "TOKENS",
    "TOKEN_FILE",
    "MAX_CIPHERTEXT_MIB",
    "MAX_BODY_MIB",
    "PUBLIC_URL",
];

#[derive(Parser, Debug)]
#[command(
    name = "rvault-sync-server",
    version,
    about = "App-agnostic zero-knowledge sync server (rContact, rVaultWiki, …)",
    long_about = "App-agnostic zero-knowledge sync server for rContact, rVaultWiki and\n\
        any other app that speaks the rVaultSync protocol.\n\n\
        With no subcommand it serves the HTTP sync API (same as `serve`).\n\
        Administration (vaults, app tags, per-vault tokens) is SSH-only: run `admin`\n\
        (alias `tui`) for the interactive TUI, or the `vault` / `token` subcommands.\n\n\
        Every RVAULT_SYNC_* variable falls back to RCONTACT_SYNC_* and then\n\
        RVAULTWIKI_SYNC_*, so existing deployments upgrade in place.",
    after_help = "Examples:\n  \
        rvault-sync-server --db /var/lib/rvault-sync/sync.sqlite        # serve\n  \
        sudo -u rvault-sync rvault-sync-server admin                    # interactive TUI\n  \
        sudo -u rvault-sync rvault-sync-server vault list\n  \
        sudo -u rvault-sync rvault-sync-server vault tag <vault_id> --app rVaultWiki --note \"Work wiki\"\n  \
        sudo -u rvault-sync rvault-sync-server token create <vault_id> --app rContact --label \"Laptop\"\n  \
        sudo -u rvault-sync rvault-sync-server token rotate <vault_id>\n  \
        sudo -u rvault-sync rvault-sync-server token revoke <token_id>\n  \
        sudo -u rvault-sync rvault-sync-server vault wipe <vault_id>\n  \
        sudo -u rvault-sync rvault-sync-server creator-token create --label \"Alice iPhone\""
)]
struct Cli {
    /// SQLite database file. Admin commands fall back to RVAULT_SYNC_DB (or a
    /// legacy RCONTACT_SYNC_DB / RVAULTWIKI_SYNC_DB) in /etc/rvault-sync/sync.env,
    /// /etc/rcontact/sync.env or /etc/rvaultwiki/sync.env, then the matching
    /// /var/lib/…/sync.sqlite.
    #[arg(long, env = "RVAULT_SYNC_DB", global = true)]
    db: Option<PathBuf>,
    #[command(flatten)]
    serve: ServeArgs,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Args, Debug, Clone)]
struct ServeArgs {
    /// Address to listen on. Keep 127.0.0.1 and put a TLS reverse proxy in front.
    #[arg(long, env = "RVAULT_SYNC_BIND", default_value = "127.0.0.1:8787")]
    bind: String,
    /// Token accepted for ALL vaults (min 16 chars). Prefer the env var or
    /// --token-file over the flag. Per-vault DB tokens are recommended.
    #[arg(long, env = "RVAULT_SYNC_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// File whose first line is a token accepted for ALL vaults (min 16 chars).
    #[arg(long, env = "RVAULT_SYNC_TOKEN_FILE")]
    token_file: Option<PathBuf>,
    /// Per-vault tokens: "vault_id=token,vault_id2=token2".
    #[arg(long, env = "RVAULT_SYNC_TOKENS", hide_env_values = true)]
    vault_tokens: Option<String>,
    /// Max size of one encrypted record, in MiB (base64-decoded).
    #[arg(long, env = "RVAULT_SYNC_MAX_CIPHERTEXT_MIB", default_value_t = 32)]
    max_ciphertext_mib: usize,
    /// Max size of one push request body, in MiB.
    #[arg(long, env = "RVAULT_SYNC_MAX_BODY_MIB", default_value_t = 160)]
    max_body_mib: usize,
    /// Publish this server through an OpenTunnel reverse tunnel (off by default).
    #[arg(
        long,
        env = "RVAULT_SYNC_TUNNEL",
        default_value = "false",
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = parse_bool_flag
    )]
    tunnel: bool,
    /// OpenTunnel relay API URL (self-hosted relays). Also honours OPENTUNNEL_API.
    #[arg(long, env = "RVAULT_SYNC_TUNNEL_API")]
    tunnel_api: Option<String>,
    /// Fixed tunnel route name. Default: a persisted random 16-character name.
    #[arg(long, env = "RVAULT_SYNC_TUNNEL_ROUTE")]
    tunnel_route: Option<String>,
    /// Directory for the tunnel identity and key (default: next to --db).
    #[arg(long, env = "RVAULT_SYNC_TUNNEL_DIR")]
    tunnel_dir: Option<PathBuf>,
}

fn parse_bool_flag(s: &str) -> Result<bool, String> {
    parse_bool(s)
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Serve the HTTP sync API (the default when no subcommand is given).
    Serve(ServeArgs),
    /// Interactive terminal UI for vaults, app tags and tokens (run over SSH).
    #[command(visible_alias = "tui")]
    Admin,
    /// Inspect, tag or delete vaults stored on this server.
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Manage per-vault Bearer tokens (stored only as SHA-256 hashes).
    #[command(subcommand)]
    Token(TokenCmd),
    /// Issue, list or revoke creator tokens (trusted devices may provision vaults).
    #[command(subcommand, name = "creator-token")]
    CreatorToken(CreatorTokenCmd),
    /// Create one-step invite codes (server URL + new vault + token in one string).
    #[command(subcommand)]
    Invite(InviteCmd),
    /// List or revoke one-code member invite bundles.
    #[command(subcommand)]
    Bundle(BundleCmd),
    /// Turn the reverse tunnel on or off, or print its public URL.
    #[command(subcommand)]
    Tunnel(TunnelCmd),
}

#[derive(Subcommand, Debug)]
enum TunnelCmd {
    /// Print whether the tunnel is on, and the saved public URL if there is one.
    #[command(after_help = "Example:\n  sudo -u rvault-sync rvault-sync-server tunnel status")]
    Status(TunnelStatusArgs),
    /// Turn the tunnel on, restart the service, and print the public https address.
    #[command(after_help = "Example:\n  sudo rvault-sync-server tunnel on")]
    On(TunnelToggleArgs),
    /// Turn the tunnel off and restart the service. The saved identity is kept.
    #[command(after_help = "Example:\n  sudo rvault-sync-server tunnel off")]
    Off(TunnelToggleArgs),
}

#[derive(Args, Debug)]
struct TunnelToggleArgs {
    /// Settings file to edit. Default: the service settings file for this install.
    #[arg(long)]
    env_file: Option<PathBuf>,
    /// Only change the settings file; do not restart the service.
    #[arg(long)]
    no_restart: bool,
}

#[derive(Args, Debug)]
struct TunnelStatusArgs {
    /// Settings file to read. Default: the service settings file for this install.
    #[arg(long)]
    env_file: Option<PathBuf>,
    /// Print one JSON object (state, enabled, url, hostname, route) on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
pub enum BundleCmd {
    /// List invite bundles (never shows secrets).
    List,
    /// Revoke one invite bundle by its id (see `bundle list`).
    Revoke { bundle_id: String },
}

#[derive(Subcommand, Debug)]
pub enum InviteCmd {
    /// Mint a fresh vault and token and print an `rvault-invite:v1:…` code.
    ///
    /// The code contains the bearer token (never a password or encryption
    /// key): send it over a private channel. The person joining pastes it into
    /// the app, which adopts the vault and sets their own master password.
    Create {
        /// Public https URL of this server, e.g. https://sync.example.com
        /// (default: RVAULT_SYNC_PUBLIC_URL).
        #[arg(long, env = "RVAULT_SYNC_PUBLIC_URL")]
        url: Option<String>,
        /// App the vault is for, e.g. rcontact or rvaultwiki.
        #[arg(long)]
        app: Option<String>,
        /// Who the invite is for, e.g. "Brother" (saved as the vault note and token label).
        #[arg(long)]
        label: Option<String>,
        /// Print one JSON object (invite, url, vault_id, token_id, app, label) on stdout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum VaultCmd {
    /// List vaults: app, records, tombstones, size, last update, tokens, note.
    List,
    /// Set a vault's non-secret app tag and/or note (`""` clears a field).
    #[command(visible_alias = "set-meta")]
    Tag {
        vault_id: String,
        /// App that owns the vault, e.g. "rContact" or "rVaultWiki".
        #[arg(long)]
        app: Option<String>,
        /// Free-text operator note, e.g. "Family contacts".
        #[arg(long)]
        note: Option<String>,
    },
    /// Delete a vault's encrypted records, its tokens and its tag/note.
    Delete {
        vault_id: String,
        /// Required: confirm the deletion.
        #[arg(long)]
        yes: bool,
    },
    /// Wipe a shared vault: purge envelopes, revoke every token and invite,
    /// and leave a tombstone so clients delete their local copy.
    Wipe { vault_id: String },
}

#[derive(Subcommand, Debug)]
pub enum TokenCmd {
    /// List tokens (never shows token values — only ids and metadata).
    List {
        /// Only tokens for this vault.
        #[arg(long)]
        vault: Option<String>,
    },
    /// Issue a new token for a vault. The token is printed once on stdout.
    Create {
        vault_id: String,
        /// Who/what uses it, e.g. "Laptop" or "Phone".
        #[arg(long, default_value = "")]
        label: String,
        /// Also tag the vault with this app, e.g. "rContact" or "rVaultWiki".
        #[arg(long)]
        app: Option<String>,
        /// Also set the vault's note.
        #[arg(long)]
        note: Option<String>,
        /// Token role: `owner` (default) or `member`.
        #[arg(long, default_value = "owner")]
        role: String,
    },
    /// Revoke all active tokens of a vault and issue a fresh one (printed once).
    Rotate {
        vault_id: String,
        /// Label for the new token (default: the previous token's label).
        #[arg(long)]
        label: Option<String>,
    },
    /// Revoke one token by its id (see `token list`).
    Revoke { token_id: String },
}

#[derive(Subcommand, Debug)]
pub enum CreatorTokenCmd {
    /// List creator tokens (never shows token values — only ids and metadata).
    List,
    /// Issue a creator token. The token is printed once on stdout.
    Create {
        /// Who/what uses it, e.g. "Alice iPhone".
        #[arg(long, default_value = "")]
        label: String,
        /// Optional lifetime in days (omit for no expiry).
        #[arg(long)]
        expires_in_days: Option<u32>,
        /// Optional maximum number of vaults this token may create.
        #[arg(long)]
        max_vaults: Option<i64>,
    },
    /// Revoke one creator token by its id (see `creator-token list`).
    Revoke { token_id: String },
}

/// Value of setting `key` from the environment: `RVAULT_SYNC_<key>`, else
/// `RCONTACT_SYNC_<key>`, else `RVAULTWIKI_SYNC_<key>` (empty values skipped).
fn env_with_fallback(key: &str, get: impl Fn(&str) -> Option<String>) -> Option<(String, String)> {
    ENV_PREFIXES.iter().find_map(|p| {
        let name = format!("{p}{key}");
        get(&name).filter(|v| !v.is_empty()).map(|v| (name, v))
    })
}

/// Copy legacy `RCONTACT_SYNC_*` / `RVAULTWIKI_SYNC_*` values into unset
/// `RVAULT_SYNC_*` variables before clap reads them. Runs first thing in
/// `main`, while the process is still single-threaded.
fn apply_legacy_env() {
    for key in ENV_KEYS {
        let target = format!("RVAULT_SYNC_{key}");
        match std::env::var_os(&target) {
            Some(v) if !v.is_empty() => continue,
            // `RVAULT_SYNC_X=` (empty) means unset, not "empty value".
            Some(_) => std::env::remove_var(&target),
            None => {}
        }
        if let Some((_, v)) = env_with_fallback(key, |n| std::env::var(n).ok()) {
            std::env::set_var(&target, v);
        }
    }
}

/// Database for admin commands: `--db` / `RVAULT_SYNC_DB` (or a legacy
/// equivalent), else the DB line of the first readable system env file, else
/// the first existing system database, else the serve default.
fn admin_db(flag: Option<PathBuf>) -> PathBuf {
    if let Some(p) = flag {
        return p;
    }
    for env in SYSTEM_ENVS {
        if let Some(p) = std::fs::read_to_string(env)
            .ok()
            .and_then(|s| db_from_env_file(&s))
        {
            return p;
        }
    }
    for db in SYSTEM_DBS {
        if Path::new(db).is_file() {
            return PathBuf::from(db);
        }
    }
    PathBuf::from(SERVE_DEFAULT_DB)
}

/// The database path in an env file, honouring the same prefix priority.
fn db_from_env_file(contents: &str) -> Option<PathBuf> {
    setting_from_env_file(contents, "DB").map(PathBuf::from)
}

/// Setting `key` (e.g. `DB`, `PUBLIC_URL`) in an env file, honouring the
/// `RVAULT_SYNC_` → `RCONTACT_SYNC_` → `RVAULTWIKI_SYNC_` priority.
fn setting_from_env_file(contents: &str, key: &str) -> Option<String> {
    let get = |name: &str| {
        contents.lines().find_map(|l| {
            let l = l.trim();
            let v = l
                .strip_prefix("export ")
                .unwrap_or(l)
                .strip_prefix(name)?
                .strip_prefix('=')?;
            Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string())
        })
    };
    env_with_fallback(key, get).map(|(_, v)| v)
}

/// Public server URL for `invite create` / the TUI when `--url` and
/// `RVAULT_SYNC_PUBLIC_URL` are unset: the setting in the first system env
/// file that has it. Skipped when `--db` was given explicitly (that run is
/// not describing the system service).
fn public_url_fallback(explicit_db: bool) -> Option<String> {
    if explicit_db {
        return None;
    }
    SYSTEM_ENVS.iter().find_map(|env| {
        std::fs::read_to_string(env)
            .ok()
            .and_then(|s| setting_from_env_file(&s, "PUBLIC_URL"))
    })
}

fn main() -> ExitCode {
    apply_legacy_env();
    let cli = Cli::parse();
    let result = match cli.cmd {
        None => run_serve(cli.db, cli.serve),
        Some(Cmd::Serve(args)) => run_serve(cli.db, args),
        Some(Cmd::Admin) => {
            let url = std::env::var("RVAULT_SYNC_PUBLIC_URL")
                .ok()
                .filter(|u| !u.is_empty())
                .or_else(|| public_url_fallback(cli.db.is_some()));
            let db = admin_db(cli.db);
            open_existing_db(&db).and_then(|conn| {
                tui::run(conn, &db, url.unwrap_or_default())
                    .map_err(|e| format!("terminal error: {e}"))
            })
        }
        Some(Cmd::Invite(c)) => {
            let url = public_url_fallback(cli.db.is_some());
            let db = admin_db(cli.db);
            open_existing_db(&db).and_then(|mut conn| cli::invite(&mut conn, c, url))
        }
        Some(Cmd::Vault(c)) => {
            let db = admin_db(cli.db);
            open_existing_db(&db).and_then(|mut conn| cli::vault(&mut conn, c))
        }
        Some(Cmd::Token(c)) => {
            let db = admin_db(cli.db);
            open_existing_db(&db).and_then(|mut conn| cli::token(&mut conn, c))
        }
        Some(Cmd::CreatorToken(c)) => {
            let db = admin_db(cli.db);
            open_existing_db(&db).and_then(|mut conn| cli::creator_token(&mut conn, c))
        }
        Some(Cmd::Bundle(c)) => {
            let db = admin_db(cli.db);
            open_existing_db(&db).and_then(|mut conn| cli::bundle(&mut conn, c))
        }
        Some(Cmd::Tunnel(cmd)) => {
            let db = admin_db(cli.db.clone());
            match cmd {
                TunnelCmd::Status(args) => tunnel_status(
                    &db,
                    cli.serve.tunnel_dir.as_deref(),
                    args.env_file.as_deref(),
                    args.json,
                ),
                TunnelCmd::On(args) => tunnel_set(
                    true,
                    args,
                    cli.db.as_deref(),
                    cli.serve.tunnel_dir.as_deref(),
                ),
                TunnelCmd::Off(args) => tunnel_set(
                    false,
                    args,
                    cli.db.as_deref(),
                    cli.serve.tunnel_dir.as_deref(),
                ),
            }
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Global token from `--token-file`: first non-empty line, trimmed.
fn read_token_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read token file {}: {e}", path.display()))?,
    );
    raw.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| Zeroizing::new(l.to_string()))
        .ok_or_else(|| format!("token file {} is empty", path.display()))
}

fn build_auth(args: &ServeArgs) -> Result<AuthConfig, String> {
    let mut auth = AuthConfig::default();
    let file_token = args
        .token_file
        .as_deref()
        .map(read_token_file)
        .transpose()?;
    for t in [
        args.token.as_deref(),
        file_token.as_deref().map(String::as_str),
    ]
    .into_iter()
    .flatten()
    {
        if t.len() < 16 {
            return Err("RVAULT_SYNC_TOKEN / token file must be at least 16 characters".into());
        }
        auth = auth.with_global_token(t);
    }
    if let Some(spec) = &args.vault_tokens {
        auth = auth.parse_vault_tokens(spec)?;
    }
    Ok(auth)
}

fn tunnel_config(db: &Path, args: &ServeArgs) -> Result<TunnelConfig, String> {
    if let Some(name) = args
        .tunnel_route
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_route_name(name)?;
    }
    let identity_dir = args
        .tunnel_dir
        .clone()
        .unwrap_or_else(|| TunnelConfig::default_identity_dir(db));
    Ok(TunnelConfig {
        enabled: args.tunnel,
        api: resolve_api_url(args.tunnel_api.as_deref())?,
        route: args
            .tunnel_route
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        identity_dir,
    })
}

fn tunnel_status(
    db: &Path,
    tunnel_dir: Option<&Path>,
    env_file: Option<&Path>,
    json: bool,
) -> Result<(), String> {
    let env_path = env_file
        .map(Path::to_path_buf)
        .unwrap_or_else(default_env_file);
    let dir = identity_dir(db, tunnel_dir, Some(&env_path));
    print_tunnel_status(&dir, tunnel_enabled_for_status(&env_path), json)
}

fn tunnel_enabled_for_status(env_path: &Path) -> bool {
    if env_path.is_file() {
        if let Ok(contents) = read_env_file(env_path) {
            return tunnel_enabled_in(&contents);
        }
    }
    std::env::var(TUNNEL_KEY)
        .ok()
        .as_deref()
        .and_then(|v| parse_bool(v).ok())
        .unwrap_or(false)
}

fn print_tunnel_status(dir: &Path, enabled: bool, json: bool) -> Result<(), String> {
    let identity = load_public_identity(dir)?;
    let state = match (enabled, identity.is_some()) {
        (false, false) => "never",
        (false, true) => "off",
        (true, _) => "on",
    };
    if json {
        let body = serde_json::json!({
            "state": state,
            "enabled": enabled,
            "url": identity.as_ref().map(|id| id.url.as_str()),
            "hostname": identity.as_ref().map(|id| id.hostname.as_str()).filter(|s| !s.is_empty()),
            "route": identity.as_ref().map(|id| id.route.as_str()).filter(|s| !s.is_empty()),
        });
        println!("{body}");
        return Ok(());
    }
    match (enabled, identity) {
        (false, None) => {
            println!(
                "The tunnel is off. It has never been turned on on this server. \
                 Turn it on with: sudo rvault-sync-server tunnel on"
            );
            Ok(())
        }
        (false, Some(id)) => {
            println!("The tunnel is off (saved address: {})", id.url);
            Ok(())
        }
        (true, None) => {
            println!("The tunnel is on, but the public address is not ready yet.");
            println!("Run `rvault-sync-server tunnel status` in a minute.");
            Ok(())
        }
        (true, Some(id)) => {
            println!("{}", id.url);
            eprintln!("hostname  {}", id.hostname);
            if !id.route.is_empty() {
                eprintln!("route     {}", id.route);
            }
            eprintln!("identity  {}", dir.display());
            eprintln!("The tunnel is on.");
            eprintln!(
                "The route name is not authentication. Anyone with the URL can reach the \
                 server; vault tokens are still required. The hostname appears in public \
                 certificate-transparency logs."
            );
            Ok(())
        }
    }
}

/// How long `tunnel on` waits for the public URL after a restart.
const TUNNEL_URL_WAIT: Duration = Duration::from_secs(20);

fn identity_dir(db: &Path, tunnel_dir: Option<&Path>, env_file: Option<&Path>) -> PathBuf {
    if let Some(dir) = tunnel_dir {
        return dir.to_path_buf();
    }
    if let Some(env) = env_file {
        if let Ok(contents) = read_env_file(env) {
            if let Some(dir) =
                env_assignment_value(&contents, "RVAULT_SYNC_TUNNEL_DIR").filter(|s| !s.is_empty())
            {
                return PathBuf::from(dir);
            }
            if let Some(db_path) =
                env_assignment_value(&contents, "RVAULT_SYNC_DB").filter(|s| !s.is_empty())
            {
                return TunnelConfig::default_identity_dir(Path::new(&db_path));
            }
        }
    }
    TunnelConfig::default_identity_dir(db)
}

fn sudo_needed() -> String {
    "need permission to change the tunnel setting; run this command with sudo".into()
}

fn current_euid() -> u32 {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() }
    }
    #[cfg(not(unix))]
    {
        1
    }
}

fn can_restart_service() -> bool {
    #[cfg(target_os = "linux")]
    {
        current_euid() == 0
    }
    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

fn restart_service() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let status = Command::new("systemctl")
            .args(["restart", rvault_sync_server::settings::SYSTEMD_UNIT])
            .status()
            .map_err(|e| format!("cannot restart the service: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err("cannot restart the service; run this command with sudo".into())
        }
    }
    #[cfg(target_os = "macos")]
    {
        let target = format!(
            "gui/{}/{}",
            current_euid(),
            rvault_sync_server::settings::LAUNCHD_LABEL
        );
        let kick = Command::new("launchctl")
            .args(["kickstart", "-k", &target])
            .status()
            .map_err(|e| format!("cannot restart the service: {e}"))?;
        if kick.success() {
            return Ok(());
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "cannot restart the service: HOME is not set".to_string())?;
        let plist = home.join("Library/LaunchAgents").join(format!(
            "{}.plist",
            rvault_sync_server::settings::LAUNCHD_LABEL
        ));
        let boot = Command::new("launchctl")
            .args(["bootstrap", &format!("gui/{}", current_euid())])
            .arg(&plist)
            .status()
            .map_err(|e| format!("cannot restart the service: {e}"))?;
        if boot.success() {
            Ok(())
        } else {
            Err("cannot restart the service; is rVaultSync installed on this Mac?".into())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err("turning the tunnel on or off is supported on Linux and macOS only".into())
    }
}

fn tunnel_enabled_in(contents: &str) -> bool {
    env_assignment_value(contents, TUNNEL_KEY)
        .as_deref()
        .and_then(|v| parse_bool(v).ok())
        .unwrap_or(false)
}

fn wait_for_tunnel_url(dir: &Path) -> bool {
    let deadline = Instant::now() + TUNNEL_URL_WAIT;
    loop {
        if matches!(load_public_identity(dir), Ok(Some(_))) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn tunnel_set(
    enable: bool,
    args: TunnelToggleArgs,
    db_flag: Option<&Path>,
    tunnel_dir_flag: Option<&Path>,
) -> Result<(), String> {
    let env_path = args.env_file.clone().unwrap_or_else(default_env_file);
    if !can_edit_env_file(&env_path) {
        return Err(sudo_needed());
    }
    if !args.no_restart && !can_restart_service() {
        return Err(sudo_needed());
    }

    let current = read_env_file(&env_path)
        .map_err(|e| format!("cannot read settings file {}: {e}", env_path.display()))?;
    let updated = set_env_assignment(&current, TUNNEL_KEY, if enable { "1" } else { "0" });
    if updated != current {
        write_env_file_atomic(&env_path, &updated)
            .map_err(|e| format!("cannot write settings file {}: {e}", env_path.display()))?;
    }

    if args.no_restart {
        if enable {
            eprintln!(
                "The tunnel is set to on in {}. Restart the service for the change to take effect.",
                env_path.display()
            );
        } else {
            eprintln!(
                "The tunnel is set to off in {}. Restart the service for the change to take effect.",
                env_path.display()
            );
            eprintln!(
                "The saved tunnel identity was kept, so turning it back on uses the same address."
            );
        }
        return Ok(());
    }

    restart_service()?;

    let db = db_flag
        .map(Path::to_path_buf)
        .unwrap_or_else(|| admin_db(None));
    let dir = identity_dir(&db, tunnel_dir_flag, Some(&env_path));

    if enable {
        eprintln!("The tunnel is on. Waiting for the public address…");
        if wait_for_tunnel_url(&dir) {
            print_tunnel_status(&dir, true, false)?;
            eprintln!("Put this https address in the apps.");
            Ok(())
        } else {
            eprintln!("The tunnel is on, but the public address is not ready yet.");
            eprintln!("Run `rvault-sync-server tunnel status` in a minute.");
            Ok(())
        }
    } else {
        let after = read_env_file(&env_path).unwrap_or_default();
        if tunnel_enabled_in(&after) {
            return Err("the tunnel setting is still on after the change".into());
        }
        eprintln!("The tunnel is off.");
        eprintln!(
            "The saved tunnel identity was kept, so turning it back on uses the same address."
        );
        Ok(())
    }
}

fn run_serve(db: Option<PathBuf>, args: ServeArgs) -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let db = db.unwrap_or_else(|| PathBuf::from(SERVE_DEFAULT_DB));
    let auth = build_auth(&args)?;
    let limits = Limits::from_mib(args.max_ciphertext_mib, args.max_body_mib)?;
    let tunnel = tunnel_config(&db, &args)?;
    if tunnel.enabled && !cfg!(unix) {
        return Err("OpenTunnel reverse tunnelling is supported on Linux and macOS only".into());
    }

    let conn = open_db(&db).map_err(|e| format!("cannot open {}: {e}", db.display()))?;
    let db_tokens = store::active_token_count(&conn).map_err(|e| e.to_string())?;
    if auth.is_empty() && db_tokens == 0 {
        tracing::warn!(
            "no tokens configured yet: every request will be rejected until you run \
             `rvault-sync-server token create <vault_id>` (or set RVAULT_SYNC_TOKENS)"
        );
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&args.bind)
            .await
            .map_err(|e| format!("cannot bind {}: {e}", args.bind))?;
        tracing::info!(
            "rvault-sync-server listening on {} (db: {}, {} active db token(s), max record {} MiB, max body {} MiB)",
            listener.local_addr().map_err(|e| e.to_string())?,
            db.display(),
            db_tokens,
            args.max_ciphertext_mib,
            args.max_body_mib,
        );
        let runtime = std::sync::Arc::new(TunnelRuntime::default());
        let hmac_key = rvault_sync_server::bundle::load_or_create_hmac_key(&db)?;
        let state = rvault_sync_server::state_with_hmac_key(
            conn,
            auth,
            limits,
            runtime.clone(),
            hmac_key,
        );
        let close_state = state.clone();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let shutdown_tx_signal = shutdown_tx.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            tracing::info!("shutting down");
            let _ = shutdown_tx_signal.send(true);
        });

        let local_shutdown = {
            let mut rx = shutdown_rx.clone();
            async move {
                let _ = rx.wait_for(|stop| *stop).await;
            }
        };

        if tunnel.enabled {
            tracing::warn!(
                "reverse tunnel enabled: loopback is not trusted; every vault request still needs a token"
            );
            let proxy = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("cannot bind tunnel listener: {e}"))?;
            let target = proxy
                .local_addr()
                .map_err(|e| format!("tunnel listener address: {e}"))?;
            tracing::info!("tunnel listener on {target} (PROXY protocol required)");
            let proxy_shutdown = {
                let mut rx = shutdown_rx.clone();
                async move {
                    let _ = rx.wait_for(|stop| *stop).await;
                }
            };
            let tunnel_shutdown = shutdown_rx.clone();
            let tunnel_task = tokio::spawn(rvault_sync_server::tunnel::run_tunnel(
                tunnel,
                target,
                runtime,
                tunnel_shutdown,
            ));
            let proxy_state = state.clone();
            let proxy_task = tokio::spawn(serve_proxy(proxy, proxy_state, proxy_shutdown));
            let local = serve_with_shutdown(listener, state, local_shutdown).await;
            let _ = shutdown_tx.send(true);
            let _ = tunnel_task.await;
            match proxy_task.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!("tunnel listener stopped: {e}"),
                Err(e) => tracing::warn!("tunnel listener task: {e}"),
            }
            local.map_err(|e| e.to_string())?;
        } else {
            serve_with_shutdown(listener, state, local_shutdown)
                .await
                .map_err(|e| e.to_string())?;
        }
        close_shared_db(close_state).await;
        Ok(())
    })
}

/// Ctrl-C, or SIGTERM from `systemctl stop` / restart.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::collections::HashMap;

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn no_subcommand_means_serve() {
        let c = Cli::try_parse_from(["x", "--db", "a.sqlite", "--bind", "0.0.0.0:1"]).unwrap();
        assert!(c.cmd.is_none());
        assert_eq!(c.serve.bind, "0.0.0.0:1");
        let c = Cli::try_parse_from(["x", "token", "list", "--db", "b.sqlite"]).unwrap();
        assert_eq!(c.db, Some(PathBuf::from("b.sqlite")));
        let c = Cli::try_parse_from(["x", "tui"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Admin)));
        let c = Cli::try_parse_from(["x", "vault", "set-meta", "v1", "--app", "rContact"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Vault(VaultCmd::Tag { .. }))));
        let c = Cli::try_parse_from(["x", "tunnel", "status"]).unwrap();
        assert!(matches!(
            c.cmd,
            Some(Cmd::Tunnel(TunnelCmd::Status(TunnelStatusArgs {
                json: false,
                ..
            })))
        ));
        let c = Cli::try_parse_from(["x", "tunnel", "status", "--json"]).unwrap();
        match c.cmd {
            Some(Cmd::Tunnel(TunnelCmd::Status(args))) => assert!(args.json),
            other => panic!("unexpected {other:?}"),
        }
        let c = Cli::try_parse_from([
            "x",
            "tunnel",
            "on",
            "--env-file",
            "demo.env",
            "--no-restart",
        ])
        .unwrap();
        match c.cmd {
            Some(Cmd::Tunnel(TunnelCmd::On(args))) => {
                assert_eq!(args.env_file, Some(PathBuf::from("demo.env")));
                assert!(args.no_restart);
            }
            other => panic!("unexpected {other:?}"),
        }
        let c = Cli::try_parse_from(["x", "tunnel", "off"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Tunnel(TunnelCmd::Off(_)))));
    }

    #[test]
    fn tunnel_is_off_by_default_and_flags_parse() {
        let c = Cli::try_parse_from(["x"]).unwrap();
        if std::env::var_os("RVAULT_SYNC_TUNNEL").is_none() {
            assert!(!c.serve.tunnel);
        }
        let c = Cli::try_parse_from([
            "x",
            "serve",
            "--tunnel",
            "--tunnel-api",
            "https://tunnel.example.com",
            "--tunnel-route",
            "sync",
        ])
        .unwrap();
        let Some(Cmd::Serve(a)) = c.cmd else { panic!() };
        assert!(a.tunnel);
        assert_eq!(a.tunnel_api.as_deref(), Some("https://tunnel.example.com"));
        assert_eq!(a.tunnel_route.as_deref(), Some("sync"));
        let cfg = tunnel_config(Path::new("/var/lib/rvault-sync/sync.sqlite"), &a).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.api, "https://tunnel.example.com");
        assert_eq!(cfg.route.as_deref(), Some("sync"));
        assert_eq!(
            cfg.identity_dir,
            PathBuf::from("/var/lib/rvault-sync/opentunnel")
        );
        let bad = Cli::try_parse_from(["x", "--tunnel-route", "Not Valid"]).unwrap();
        assert!(tunnel_config(Path::new("sync.sqlite"), &bad.serve).is_err());
    }

    #[test]
    fn size_flags_parse() {
        let c = Cli::try_parse_from(["x"]).unwrap();
        if std::env::var_os("RVAULT_SYNC_MAX_CIPHERTEXT_MIB").is_none() {
            assert_eq!(c.serve.max_ciphertext_mib, 32);
        }
        if std::env::var_os("RVAULT_SYNC_MAX_BODY_MIB").is_none() {
            assert_eq!(c.serve.max_body_mib, 160);
        }
        let c = Cli::try_parse_from([
            "x",
            "serve",
            "--max-ciphertext-mib",
            "4",
            "--max-body-mib",
            "64",
        ])
        .unwrap();
        let Some(Cmd::Serve(a)) = c.cmd else { panic!() };
        assert_eq!((a.max_ciphertext_mib, a.max_body_mib), (4, 64));
    }

    #[test]
    fn env_prefix_priority() {
        let env: HashMap<&str, &str> = [
            ("RCONTACT_SYNC_DB", "/legacy/contact.sqlite"),
            ("RVAULTWIKI_SYNC_DB", "/legacy/wiki.sqlite"),
            ("RVAULTWIKI_SYNC_BIND", "127.0.0.1:8788"),
            ("RVAULT_SYNC_TOKEN", ""),
            ("RCONTACT_SYNC_TOKEN", "legacy-token-0123456789"),
            ("RVAULT_SYNC_TOKENS", "v=new-token-0123456789"),
            ("RCONTACT_SYNC_TOKENS", "v=old-token-0123456789"),
        ]
        .into_iter()
        .collect();
        let get = |n: &str| env.get(n).map(|v| (*v).to_string());
        assert_eq!(
            env_with_fallback("DB", get).unwrap().1,
            "/legacy/contact.sqlite"
        );
        assert_eq!(env_with_fallback("BIND", get).unwrap().1, "127.0.0.1:8788");
        assert_eq!(
            env_with_fallback("TOKEN", get).unwrap(),
            (
                "RCONTACT_SYNC_TOKEN".to_string(),
                "legacy-token-0123456789".to_string()
            ),
            "empty new-style value falls through"
        );
        assert_eq!(
            env_with_fallback("TOKENS", get).unwrap().1,
            "v=new-token-0123456789"
        );
        assert_eq!(env_with_fallback("TOKEN_FILE", get), None);
    }

    #[test]
    fn env_file_db_parsing() {
        assert_eq!(
            db_from_env_file(
                "# c\nRVAULT_SYNC_BIND=x\nRVAULT_SYNC_DB=/var/lib/rvault-sync/s.sqlite\n"
            ),
            Some(PathBuf::from("/var/lib/rvault-sync/s.sqlite"))
        );
        assert_eq!(
            db_from_env_file("export RVAULT_SYNC_DB=\"/d b\"\n"),
            Some(PathBuf::from("/d b"))
        );
        // Legacy env files keep working unchanged.
        assert_eq!(
            db_from_env_file("RCONTACT_SYNC_DB=/var/lib/rcontact/sync.sqlite\n"),
            Some(PathBuf::from("/var/lib/rcontact/sync.sqlite"))
        );
        assert_eq!(
            db_from_env_file("RVAULTWIKI_SYNC_DB='/var/lib/rvaultwiki/sync.sqlite'\n"),
            Some(PathBuf::from("/var/lib/rvaultwiki/sync.sqlite"))
        );
        // New name wins over a legacy one in the same file.
        assert_eq!(
            db_from_env_file("RCONTACT_SYNC_DB=/old\nRVAULT_SYNC_DB=/new\n"),
            Some(PathBuf::from("/new"))
        );
        assert_eq!(db_from_env_file("RVAULT_SYNC_TOKEN=abc\n"), None);
        assert_eq!(
            setting_from_env_file(
                "RCONTACT_SYNC_PUBLIC_URL=https://old.example\nRVAULT_SYNC_PUBLIC_URL=\"https://sync.example\"\n",
                "PUBLIC_URL"
            ),
            Some("https://sync.example".into())
        );
        assert_eq!(
            setting_from_env_file("RVAULT_SYNC_DB=/x\n", "PUBLIC_URL"),
            None
        );
        assert_eq!(db_from_env_file("RVAULT_SYNC_DBX=/nope\n"), None);
    }

    #[test]
    fn token_file_and_auth() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("token");
        std::fs::write(&f, "\n  file-token-0123456789  \nignored\n").unwrap();
        assert_eq!(
            read_token_file(&f).unwrap().as_str(),
            "file-token-0123456789"
        );
        let mut args = Cli::try_parse_from(["x"]).unwrap().serve;
        args.token = None;
        args.vault_tokens = None;
        args.token_file = Some(f.clone());
        assert!(!build_auth(&args).unwrap().is_empty());
        std::fs::write(&f, "short\n").unwrap();
        assert!(build_auth(&args).is_err());
        std::fs::write(&f, "\n\n").unwrap();
        assert!(build_auth(&args).is_err());
        args.token_file = Some(dir.path().join("missing"));
        assert!(build_auth(&args).is_err());
    }
}
