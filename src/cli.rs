//! Non-interactive admin subcommands (`vault …`, `token …`).
//!
//! New tokens go to **stdout** on a line of their own; everything else goes to
//! stderr, so `token create <vault> 2>/dev/null` yields just the token.

use rusqlite::Connection;
use rvault_sync_server::invite::InvitePayload;
use rvault_sync_server::store::{self, fmt_bytes, fmt_ts, NewToken, TokenRole};

use crate::{BundleCmd, CreatorTokenCmd, InviteCmd, TokenCmd, VaultCmd};

fn opt_ts(t: Option<i64>) -> String {
    t.map_or_else(|| "-".into(), fmt_ts)
}

pub fn vault(conn: &mut Connection, cmd: VaultCmd) -> Result<(), String> {
    match cmd {
        VaultCmd::List => {
            let vaults = store::list_vaults(conn).map_err(|e| e.to_string())?;
            if vaults.is_empty() {
                eprintln!("no vaults yet (none synced, no tokens issued)");
                return Ok(());
            }
            println!(
                "{:<38} {:<12} {:>9} {:>6} {:>10}  {:<20}  {:>6}  NOTE",
                "VAULT_ID", "APP", "ENVELOPES", "DEL", "SIZE", "LAST UPDATED", "TOKENS"
            );
            for v in vaults {
                println!(
                    "{:<38} {:<12} {:>9} {:>6} {:>10}  {:<20}  {:>6}  {}",
                    v.vault_id,
                    if v.app.is_empty() { "-" } else { &v.app },
                    v.active_records,
                    v.tombstones,
                    fmt_bytes(v.bytes),
                    opt_ts(v.last_updated),
                    v.active_tokens,
                    v.note
                );
            }
            Ok(())
        }
        VaultCmd::Tag {
            vault_id,
            app,
            note,
        } => {
            if app.is_none() && note.is_none() {
                return Err("nothing to change: pass --app and/or --note (\"\" clears)".into());
            }
            let (app, note) =
                store::set_vault_meta(conn, &vault_id, app.as_deref(), note.as_deref())
                    .map_err(|e| e.to_string())?;
            eprintln!(
                "vault {vault_id}: app {}, note {}",
                if app.is_empty() {
                    "-".into()
                } else {
                    format!("{app:?}")
                },
                if note.is_empty() {
                    "-".into()
                } else {
                    format!("{note:?}")
                }
            );
            Ok(())
        }
        VaultCmd::Delete { vault_id, yes } => {
            if !yes {
                return Err(format!(
                    "refusing to delete vault {vault_id} without --yes \
                     (this removes all of its encrypted records and tokens from the server)"
                ));
            }
            let (envs, toks) = store::delete_vault(conn, &vault_id).map_err(|e| e.to_string())?;
            eprintln!("deleted vault {vault_id}: {envs} record(s), {toks} token(s), tag/note");
            Ok(())
        }
        VaultCmd::Wipe { vault_id } => {
            let wiped = store::wipe_vault(conn, &vault_id).map_err(|e| e.to_string())?;
            eprintln!(
                "wiped vault {}: {} record(s), {} token(s) revoked, tombstone at {}",
                wiped.vault_id,
                wiped.envelopes,
                wiped.tokens,
                fmt_ts(wiped.wiped_at)
            );
            Ok(())
        }
    }
}

fn print_new(new: &NewToken, what: &str) {
    let label = if new.info.label.is_empty() {
        String::new()
    } else {
        format!(" ({})", new.info.label)
    };
    eprintln!(
        "{what} token {} for vault {}{label}:\n",
        new.info.id, new.info.vault_id
    );
    println!("{}", new.token.as_str());
    let hint = match new.info.role {
        TokenRole::Owner => {
            "Enter it in the app's sync settings for this vault. It works immediately.\n\
             rVaultWiki and rContact's main vault: Settings → Sync.\n\
             Shared vaults in rContact and rCamMonitor: Settings → Shared."
        }
        TokenRole::Member => {
            "Enter it in the app to sync this shared vault. It works immediately.\n\
             rContact and rCamMonitor: Settings → Shared."
        }
    };
    eprintln!(
        "\nCopy it now: it is stored only as a SHA-256 hash and cannot be shown again.\n\
         {hint}"
    );
}

pub fn token(conn: &mut Connection, cmd: TokenCmd) -> Result<(), String> {
    match cmd {
        TokenCmd::List { vault } => {
            let toks = store::list_tokens(conn, vault.as_deref()).map_err(|e| e.to_string())?;
            if toks.is_empty() {
                eprintln!("no tokens");
                return Ok(());
            }
            println!(
                "{:<16}  {:<38} {:<8} {:<20} {:<20}  {:<20}  STATUS",
                "TOKEN ID", "VAULT ID", "ROLE", "LABEL", "CREATED", "LAST USED"
            );
            for t in toks {
                println!(
                    "{:<16}  {:<38} {:<8} {:<20} {:<20}  {:<20}  {}",
                    t.id,
                    t.vault_id,
                    t.role.as_str(),
                    t.label,
                    fmt_ts(t.created_at),
                    opt_ts(t.last_used_at),
                    if t.is_active() { "ACTIVE" } else { "REVOKED" }
                );
            }
            Ok(())
        }
        TokenCmd::Create {
            vault_id,
            label,
            app,
            note,
            role,
        } => {
            // Validate the tag first so a bad --app never leaves a stray token.
            if let Some(a) = &app {
                store::clean_app(a).map_err(|e| e.to_string())?;
            }
            if let Some(n) = &note {
                store::clean_note(n).map_err(|e| e.to_string())?;
            }
            let role = store::TokenRole::parse(&role).map_err(|e| e.to_string())?;
            let new = store::create_token_with_role(conn, &vault_id, &label, role)
                .map_err(|e| e.to_string())?;
            if app.is_some() || note.is_some() {
                store::set_vault_meta(conn, &vault_id, app.as_deref(), note.as_deref())
                    .map_err(|e| e.to_string())?;
            }
            print_new(&new, "New");
            Ok(())
        }
        TokenCmd::Rotate { vault_id, label } => {
            let (new, revoked) = store::rotate_token(conn, &vault_id, label.as_deref())
                .map_err(|e| e.to_string())?;
            eprintln!("revoked {revoked} active token(s) for vault {vault_id}");
            print_new(&new, "New");
            Ok(())
        }
        TokenCmd::Revoke { token_id } => {
            let t = store::revoke_token(conn, &token_id).map_err(|e| e.to_string())?;
            eprintln!(
                "revoked token {} for vault {} — clients receive token_revoked and the next request is rejected",
                t.id, t.vault_id
            );
            Ok(())
        }
    }
}

pub fn creator_token(conn: &mut rusqlite::Connection, cmd: CreatorTokenCmd) -> Result<(), String> {
    match cmd {
        CreatorTokenCmd::List => {
            let toks = store::list_creator_tokens(conn).map_err(|e| e.to_string())?;
            if toks.is_empty() {
                eprintln!("no creator tokens");
                return Ok(());
            }
            println!(
                "{:<16}  {:<20} {:<20}  {:<20}  {:<20}  {:>6}  STATUS",
                "TOKEN ID", "LABEL", "CREATED", "LAST USED", "EXPIRES", "VAULTS"
            );
            for t in toks {
                let quota = match t.max_vaults {
                    Some(max) => format!("{}/{}", t.vaults_created, max),
                    None => t.vaults_created.to_string(),
                };
                println!(
                    "{:<16}  {:<20} {:<20}  {:<20}  {:<20}  {:>6}  {}",
                    t.id,
                    t.label,
                    fmt_ts(t.created_at),
                    opt_ts(t.last_used_at),
                    opt_ts(t.expires_at),
                    quota,
                    if t.revoked_at.is_some() {
                        "REVOKED"
                    } else if t.is_active() {
                        "ACTIVE"
                    } else {
                        "EXPIRED"
                    }
                );
            }
            Ok(())
        }
        CreatorTokenCmd::Create {
            label,
            expires_in_days,
            max_vaults,
        } => {
            let expires_at = match expires_in_days {
                Some(0) => return Err("expires-in-days must be at least 1".into()),
                Some(days) => Some(store::now_ms() + i64::from(days) * 86_400_000),
                None => None,
            };
            let new = store::create_creator_token(conn, &label, expires_at, max_vaults)
                .map_err(|e| e.to_string())?;
            let label = if new.info.label.is_empty() {
                String::new()
            } else {
                format!(" ({})", new.info.label)
            };
            eprintln!("New creator token {}{label}:\n", new.info.id);
            println!("{}", new.token.as_str());
            eprintln!(
                "\nCopy it now: it is stored only as a SHA-256 hash and cannot be shown again.\n\
                 Give it only to a trusted device. Use it to create a shared vault in the app.\n\
                 rContact and rCamMonitor: Settings → Shared → Create Shared Vault."
            );
            Ok(())
        }
        CreatorTokenCmd::Revoke { token_id } => {
            let t = store::revoke_creator_token(conn, &token_id).map_err(|e| e.to_string())?;
            eprintln!(
                "revoked creator token {} — rejected from the next request on",
                t.id
            );
            Ok(())
        }
    }
}

/// `invite create`: mint a vault + token and print the one-line invite code on
/// stdout (everything else on stderr). `fallback_url` is the public URL from
/// `RVAULT_SYNC_PUBLIC_URL`'s env-file equivalent when `--url` is absent.
pub fn invite(
    conn: &mut Connection,
    cmd: InviteCmd,
    fallback_url: Option<String>,
) -> Result<(), String> {
    match cmd {
        InviteCmd::Create {
            url,
            app,
            label,
            json,
        } => {
            let url = url
                .filter(|u| !u.trim().is_empty())
                .or(fallback_url)
                .ok_or_else(|| {
                    "no server URL: pass --url https://sync.example.com \
                     or set RVAULT_SYNC_PUBLIC_URL"
                        .to_string()
                })?;
            // Validate everything before minting so a typo leaves no stray token.
            let url = rvault_sync_server::invite::normalize_url(&url).map_err(|e| e.to_string())?;
            let (vault_id, token, token_id) =
                store::create_invite(conn, app.as_deref(), label.as_deref())
                    .map_err(|e| e.to_string())?;
            let payload =
                InvitePayload::new(&url, &vault_id, &token, app.as_deref(), label.as_deref())
                    .map_err(|e| e.to_string())?;
            let code = payload.encode();
            if json {
                let out = serde_json::json!({
                    "invite": code,
                    "url": payload.url,
                    "vault_id": vault_id,
                    "token_id": token_id,
                    "app": payload.app,
                    "label": payload.label,
                });
                println!("{out}");
            } else {
                eprintln!("New invite for vault {vault_id}:");
                eprintln!("  server   {}", payload.url);
                eprintln!("  token id {token_id}");
                eprintln!("  app      {}", payload.app.as_deref().unwrap_or("-"));
                eprintln!("  label    {}\n", payload.label.as_deref().unwrap_or("-"));
                println!("{code}");
                eprintln!(
                    "\nThis invite contains the vault's bearer token, shown only here: send it \
                     over a private channel.\nIt never contains a password or encryption key — \
                     the person joining sets their own master password.\n\
                     Paste the code into the app to join this vault.\n\
                     rVaultWiki and rContact: Settings → Sync. \
                     rCamMonitor: Settings → Shared → Join with Invite.\n\
                     Revoke it any time with: rvault-sync-server token revoke {token_id}"
                );
            }
            Ok(())
        }
    }
}

pub fn bundle(conn: &mut Connection, cmd: BundleCmd) -> Result<(), String> {
    match cmd {
        BundleCmd::List => {
            let rows =
                rvault_sync_server::bundle::list_all_bundles(conn).map_err(|e| e.to_string())?;
            if rows.is_empty() {
                eprintln!("no invite bundles");
                return Ok(());
            }
            println!(
                "{:<32}  {:<16}  {:<12}  {:<10}  {:<20}  {:<20}  PAYLOAD",
                "BUNDLE ID", "CREATOR", "APP", "STATE", "CREATED", "EXPIRES"
            );
            for b in rows {
                println!(
                    "{:<32}  {:<16}  {:<12}  {:<10}  {:<20}  {:<20}  {}",
                    b.id,
                    b.creator_id,
                    if b.app.is_empty() { "-" } else { &b.app },
                    b.state.as_str(),
                    fmt_ts(b.created_at),
                    fmt_ts(b.expires_at),
                    if b.has_payload { "yes" } else { "no" }
                );
            }
            Ok(())
        }
        BundleCmd::Revoke { bundle_id } => {
            let closed = rvault_sync_server::bundle::admin_revoke_bundle(conn, &bundle_id)
                .map_err(|e| e.to_string())?;
            eprintln!(
                "revoked invite bundle {} (state {})",
                closed.id,
                closed.state.as_str()
            );
            Ok(())
        }
    }
}
