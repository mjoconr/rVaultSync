//! Non-interactive admin subcommands (`vault …`, `token …`).
//!
//! New tokens go to **stdout** on a line of their own; everything else goes to
//! stderr, so `token create <vault> 2>/dev/null` yields just the token.

use rusqlite::Connection;
use rvault_sync_server::store::{self, fmt_bytes, fmt_ts, NewToken};

use crate::{TokenCmd, VaultCmd};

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
    eprintln!(
        "\nCopy it now: it is stored only as a SHA-256 hash and cannot be shown again.\n\
         Enter it in the app (Settings → Sync) for this vault. It works immediately."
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
                "{:<16}  {:<38} {:<20} {:<20}  {:<20}  STATUS",
                "TOKEN ID", "VAULT ID", "LABEL", "CREATED", "LAST USED"
            );
            for t in toks {
                println!(
                    "{:<16}  {:<38} {:<20} {:<20}  {:<20}  {}",
                    t.id,
                    t.vault_id,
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
        } => {
            // Validate the tag first so a bad --app never leaves a stray token.
            if let Some(a) = &app {
                store::clean_app(a).map_err(|e| e.to_string())?;
            }
            if let Some(n) = &note {
                store::clean_note(n).map_err(|e| e.to_string())?;
            }
            let new = store::create_token(conn, &vault_id, &label).map_err(|e| e.to_string())?;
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
                "revoked token {} for vault {} — rejected from the next request on",
                t.id, t.vault_id
            );
            Ok(())
        }
    }
}
