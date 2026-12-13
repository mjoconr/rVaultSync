//! SQLite-backed per-vault token store and vault administration.
//!
//! Tokens are generated from the OS CSPRNG (32 bytes → 64 hex chars), shown
//! to the operator exactly once and stored only as SHA-256 digests. The HTTP
//! server reads this table live on every request, so creating, rotating or
//! revoking a token over SSH takes effect immediately — no restart needed.
//!
//! Vaults can carry optional, **non-secret** operator metadata in
//! `vault_meta` (an `app` tag such as `rContact` / `rVaultWiki`, and a free
//! text `note`). It is never sent to clients and never derived from vault
//! contents, so it doesn't weaken the zero-knowledge design.

use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Don't rewrite `last_used_at` more often than this (ms) per token, so a busy
/// sync client doesn't turn every request into a write.
const LAST_USED_GRANULARITY_MS: i64 = 60_000;

/// Errors from admin operations (CLI / TUI).
#[derive(Debug)]
pub enum AdminError {
    InvalidVaultId(String),
    TokenNotFound(String),
    TokenAlreadyRevoked(String),
    VaultNotFound(String),
    InvalidMeta(String),
    Db(rusqlite::Error),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidVaultId(v) => {
                write!(f, "invalid vault id {v:?} (1-128 chars of A-Z a-z 0-9 - _)")
            }
            Self::TokenNotFound(t) => write!(f, "no token with id {t:?}"),
            Self::TokenAlreadyRevoked(t) => write!(f, "token {t} is already revoked"),
            Self::VaultNotFound(v) => write!(f, "no vault {v:?} on this server"),
            Self::InvalidMeta(m) => write!(f, "{m}"),
            Self::Db(e) => write!(f, "database error: {e}"),
        }
    }
}

impl std::error::Error for AdminError {}

impl From<rusqlite::Error> for AdminError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}

pub type AdminResult<T> = Result<T, AdminError>;

/// Same strict rules the HTTP API applies to vault / record / device ids.
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn from_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub(crate) fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Max length (chars) of a vault's `app` tag.
pub const MAX_APP_LEN: usize = 32;
/// Max length (chars) of a vault's `note`.
pub const MAX_NOTE_LEN: usize = 200;

/// Create the `vault_tokens` and `vault_meta` tables if missing. Idempotent
/// and purely additive, so it is safe on databases written by
/// `rcontact-sync-server` v0.2/v0.3 and `rvaultwiki-sync-server`.
pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS vault_tokens (
             id TEXT PRIMARY KEY,
             vault_id TEXT NOT NULL,
             label TEXT NOT NULL DEFAULT '',
             token_hash TEXT NOT NULL UNIQUE,
             created_at INTEGER NOT NULL,
             last_used_at INTEGER,
             revoked_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS idx_tokens_vault ON vault_tokens(vault_id, revoked_at);
         CREATE TABLE IF NOT EXISTS vault_meta (
             vault_id TEXT PRIMARY KEY,
             app TEXT NOT NULL DEFAULT '',
             note TEXT NOT NULL DEFAULT '',
             updated_at INTEGER NOT NULL DEFAULT 0
         );",
    )
}

/// One row of `vault_tokens` (never includes the token itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl TokenInfo {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// A freshly issued token. `token` is the only copy of the plaintext; it is
/// wiped from memory when this value is dropped.
pub struct NewToken {
    pub info: TokenInfo,
    pub token: Zeroizing<String>,
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewToken")
            .field("info", &self.info)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Summary of one vault known to the server (has records and/or tokens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultInfo {
    pub vault_id: String,
    pub active_records: i64,
    pub tombstones: i64,
    pub bytes: i64,
    pub last_updated: Option<i64>,
    pub active_tokens: i64,
    pub total_tokens: i64,
    /// Operator tag, e.g. `rContact` / `rVaultWiki` (empty when untagged).
    pub app: String,
    /// Operator note (empty when none).
    pub note: String,
}

fn check_vault(vault_id: &str) -> AdminResult<()> {
    if valid_id(vault_id) {
        Ok(())
    } else {
        Err(AdminError::InvalidVaultId(vault_id.to_string()))
    }
}

fn insert_token(conn: &Connection, vault_id: &str, label: &str) -> AdminResult<NewToken> {
    let mut raw = Zeroizing::new([0u8; 32]);
    sys_rng().fill_bytes(raw.as_mut());
    let token = Zeroizing::new(to_hex(raw.as_ref()));
    let mut id_raw = [0u8; 8];
    sys_rng().fill_bytes(&mut id_raw);
    let info = TokenInfo {
        id: to_hex(&id_raw),
        vault_id: vault_id.to_string(),
        label: label.trim().to_string(),
        created_at: now_ms(),
        last_used_at: None,
        revoked_at: None,
    };
    conn.execute(
        "INSERT INTO vault_tokens (id, vault_id, label, token_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            info.id,
            info.vault_id,
            info.label,
            to_hex(&token_digest(&token)),
            info.created_at
        ],
    )?;
    Ok(NewToken { info, token })
}

/// Issue a new token for `vault_id` (the vault need not have synced yet).
pub fn create_token(conn: &Connection, vault_id: &str, label: &str) -> AdminResult<NewToken> {
    check_vault(vault_id)?;
    insert_token(conn, vault_id, label)
}

/// OS entropy source (infallible wrapper: a failing OS RNG aborts via panic).
fn sys_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// A random RFC 4122 version-4 UUID from the OS CSPRNG.
fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    sys_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = to_hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Mint everything an invite needs: a fresh random `vault_id` and a token
/// bound to it (same generator and SHA-256-hashed storage as `token create`).
/// `app` / `label` are saved as the vault's app tag and note (and `label` as
/// the token label) when given. Returns `(vault_id, plaintext_token, token_id)`;
/// the plaintext is the only copy. Atomic: a bad `app` / `label` leaves nothing behind.
pub fn create_invite(
    conn: &mut Connection,
    app: Option<&str>,
    label: Option<&str>,
) -> AdminResult<(String, Zeroizing<String>, String)> {
    let app = app.map(str::trim).filter(|s| !s.is_empty());
    let label = label.map(str::trim).filter(|s| !s.is_empty());
    if let Some(a) = app {
        clean_app(a)?;
    }
    if let Some(l) = label {
        clean_note(l)?;
    }
    let vault_id = uuid_v4();
    let tx = conn.transaction()?;
    let new = insert_token(&tx, &vault_id, label.unwrap_or(""))?;
    if app.is_some() || label.is_some() {
        set_vault_meta(&tx, &vault_id, app, label)?;
    }
    tx.commit()?;
    Ok((vault_id, new.token, new.info.id))
}

/// Revoke every active token for `vault_id` and issue a fresh one, atomically.
/// With no label, the newest previous token's label is reused.
pub fn rotate_token(
    conn: &mut Connection,
    vault_id: &str,
    label: Option<&str>,
) -> AdminResult<(NewToken, usize)> {
    check_vault(vault_id)?;
    let tx = conn.transaction()?;
    let label = match label {
        Some(l) => l.to_string(),
        None => tx
            .query_row(
                "SELECT label FROM vault_tokens WHERE vault_id = ?1
                 ORDER BY revoked_at IS NULL DESC, created_at DESC LIMIT 1",
                params![vault_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default(),
    };
    let revoked = tx.execute(
        "UPDATE vault_tokens SET revoked_at = ?2 WHERE vault_id = ?1 AND revoked_at IS NULL",
        params![vault_id, now_ms()],
    )?;
    let new = insert_token(&tx, vault_id, &label)?;
    tx.commit()?;
    Ok((new, revoked))
}

/// Revoke one token by id.
pub fn revoke_token(conn: &Connection, token_id: &str) -> AdminResult<TokenInfo> {
    let info =
        get_token(conn, token_id)?.ok_or_else(|| AdminError::TokenNotFound(token_id.into()))?;
    if !info.is_active() {
        return Err(AdminError::TokenAlreadyRevoked(info.id));
    }
    conn.execute(
        "UPDATE vault_tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
        params![token_id, now_ms()],
    )?;
    Ok(get_token(conn, token_id)?.unwrap_or(info))
}

fn row_to_token(r: &rusqlite::Row<'_>) -> rusqlite::Result<TokenInfo> {
    Ok(TokenInfo {
        id: r.get(0)?,
        vault_id: r.get(1)?,
        label: r.get(2)?,
        created_at: r.get(3)?,
        last_used_at: r.get(4)?,
        revoked_at: r.get(5)?,
    })
}

const TOKEN_COLS: &str = "id, vault_id, label, created_at, last_used_at, revoked_at";

pub fn get_token(conn: &Connection, token_id: &str) -> AdminResult<Option<TokenInfo>> {
    Ok(conn
        .query_row(
            &format!("SELECT {TOKEN_COLS} FROM vault_tokens WHERE id = ?1"),
            params![token_id],
            row_to_token,
        )
        .optional()?)
}

/// All tokens (optionally for one vault): active first, newest first.
pub fn list_tokens(conn: &Connection, vault_id: Option<&str>) -> AdminResult<Vec<TokenInfo>> {
    let sql = format!(
        "SELECT {TOKEN_COLS} FROM vault_tokens WHERE ?1 IS NULL OR vault_id = ?1
         ORDER BY vault_id, revoked_at IS NOT NULL, created_at DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![vault_id], row_to_token)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Number of active (non-revoked) DB tokens across all vaults.
pub fn active_token_count(conn: &Connection) -> AdminResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM vault_tokens WHERE revoked_at IS NULL",
        [],
        |r| r.get(0),
    )?)
}

/// Every vault with synced records and/or tokens.
pub fn list_vaults(conn: &Connection) -> AdminResult<Vec<VaultInfo>> {
    let mut stmt = conn.prepare(
        "WITH ids AS (
             SELECT DISTINCT vault_id FROM envelopes
             UNION SELECT DISTINCT vault_id FROM vault_tokens
             UNION SELECT vault_id FROM vault_meta
         ),
         env AS (
             SELECT vault_id,
                    SUM(deleted = 0) AS active,
                    SUM(deleted != 0) AS tomb,
                    SUM(LENGTH(ciphertext)) AS bytes,
                    MAX(received_at) AS last
             FROM envelopes GROUP BY vault_id
         ),
         tok AS (
             SELECT vault_id, SUM(revoked_at IS NULL) AS active, COUNT(*) AS total
             FROM vault_tokens GROUP BY vault_id
         )
         SELECT ids.vault_id, COALESCE(env.active, 0), COALESCE(env.tomb, 0),
                COALESCE(env.bytes, 0), env.last,
                COALESCE(tok.active, 0), COALESCE(tok.total, 0),
                COALESCE(m.app, ''), COALESCE(m.note, '')
         FROM ids
         LEFT JOIN env ON env.vault_id = ids.vault_id
         LEFT JOIN tok ON tok.vault_id = ids.vault_id
         LEFT JOIN vault_meta m ON m.vault_id = ids.vault_id
         ORDER BY ids.vault_id",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(VaultInfo {
                vault_id: r.get(0)?,
                active_records: r.get(1)?,
                tombstones: r.get(2)?,
                bytes: r.get(3)?,
                last_updated: r.get(4)?,
                active_tokens: r.get(5)?,
                total_tokens: r.get(6)?,
                app: r.get(7)?,
                note: r.get(8)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Normalise and validate an `app` tag: trimmed, 1-32 chars of
/// `A-Z a-z 0-9 - _ .` (empty clears it).
pub fn clean_app(app: &str) -> AdminResult<String> {
    let app = app.trim();
    if app.chars().count() > MAX_APP_LEN
        || !app
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AdminError::InvalidMeta(format!(
            "invalid app tag {app:?} (up to {MAX_APP_LEN} chars of A-Z a-z 0-9 - _ .)"
        )));
    }
    Ok(app.to_string())
}

/// Normalise and validate a note: trimmed, no control characters, ≤ 200 chars.
pub fn clean_note(note: &str) -> AdminResult<String> {
    let note = note.trim();
    if note.chars().count() > MAX_NOTE_LEN || note.chars().any(char::is_control) {
        return Err(AdminError::InvalidMeta(format!(
            "invalid note (up to {MAX_NOTE_LEN} chars, no control characters)"
        )));
    }
    Ok(note.to_string())
}

/// A vault's `(app, note)`; empty strings when it was never tagged (e.g. any
/// vault created by an older `rcontact-sync-server`).
pub fn get_vault_meta(conn: &Connection, vault_id: &str) -> AdminResult<(String, String)> {
    Ok(conn
        .query_row(
            "SELECT app, note FROM vault_meta WHERE vault_id = ?1",
            params![vault_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .unwrap_or_default())
}

/// Set a vault's `app` tag and/or `note` (`None` leaves that field as is,
/// `Some("")` clears it). Works for any valid vault id, synced or not.
pub fn set_vault_meta(
    conn: &Connection,
    vault_id: &str,
    app: Option<&str>,
    note: Option<&str>,
) -> AdminResult<(String, String)> {
    check_vault(vault_id)?;
    let app = app.map(clean_app).transpose()?;
    let note = note.map(clean_note).transpose()?;
    let (cur_app, cur_note) = get_vault_meta(conn, vault_id)?;
    let app = app.unwrap_or(cur_app);
    let note = note.unwrap_or(cur_note);
    if app.is_empty() && note.is_empty() {
        conn.execute(
            "DELETE FROM vault_meta WHERE vault_id = ?1",
            params![vault_id],
        )?;
    } else {
        conn.execute(
            "INSERT INTO vault_meta (vault_id, app, note, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(vault_id) DO UPDATE SET
                 app = excluded.app, note = excluded.note, updated_at = excluded.updated_at",
            params![vault_id, app, note, now_ms()],
        )?;
    }
    Ok((app, note))
}

/// Deleted rows: (envelopes, tokens). Also removes the vault's metadata.
pub fn delete_vault(conn: &mut Connection, vault_id: &str) -> AdminResult<(usize, usize)> {
    check_vault(vault_id)?;
    let tx = conn.transaction()?;
    let envs = tx.execute(
        "DELETE FROM envelopes WHERE vault_id = ?1",
        params![vault_id],
    )?;
    let toks = tx.execute(
        "DELETE FROM vault_tokens WHERE vault_id = ?1",
        params![vault_id],
    )?;
    let meta = tx.execute(
        "DELETE FROM vault_meta WHERE vault_id = ?1",
        params![vault_id],
    )?;
    if envs == 0 && toks == 0 && meta == 0 {
        return Err(AdminError::VaultNotFound(vault_id.to_string()));
    }
    tx.commit()?;
    Ok((envs, toks))
}

/// HTTP auth: does `digest` match an active DB token for `vault_id`?
/// Every active hash for the vault is compared in constant time.
pub(crate) fn db_token_allows(
    conn: &Connection,
    vault_id: &str,
    digest: &[u8; 32],
) -> rusqlite::Result<bool> {
    use subtle::ConstantTimeEq;
    let mut stmt = conn.prepare_cached(
        "SELECT id, token_hash, last_used_at FROM vault_tokens
         WHERE vault_id = ?1 AND revoked_at IS NULL",
    )?;
    let rows = stmt
        .query_map(params![vault_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let mut matched: Option<(String, Option<i64>)> = None;
    for (id, hash, last) in rows {
        let Some(stored) = from_hex32(&hash) else {
            continue;
        };
        if bool::from(stored.ct_eq(digest)) && matched.is_none() {
            matched = Some((id, last));
        }
    }
    let Some((id, last)) = matched else {
        return Ok(false);
    };
    let now = now_ms();
    if last.is_none_or(|l| now - l >= LAST_USED_GRANULARITY_MS) {
        // Best effort: a busy DB must not turn a valid token into a 500.
        if let Err(e) = conn.execute(
            "UPDATE vault_tokens SET last_used_at = ?2 WHERE id = ?1",
            params![id, now],
        ) {
            tracing::warn!("could not record token use: {e}");
        }
    }
    Ok(true)
}

/// Format a millisecond Unix timestamp as `YYYY-MM-DD HH:MM UTC`.
pub fn fmt_ts(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        sod / 3600,
        (sod % 3600) / 60
    )
}

/// Human-readable byte count.
pub fn fmt_bytes(n: i64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    if n < 1024 {
        format!("{n} B")
    } else if f < 1024.0 * 1024.0 {
        format!("{:.1} KiB", f / 1024.0)
    } else if f < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MiB", f / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GiB", f / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_memory_db;

    #[test]
    fn tokens_are_random_hex_and_stored_hashed() {
        let conn = open_memory_db().unwrap();
        let a = create_token(&conn, "vault-a", "Laptop").unwrap();
        let b = create_token(&conn, "vault-a", "").unwrap();
        assert_eq!(a.token.len(), 64);
        assert!(a
            .token
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(*a.token, *b.token);
        assert_eq!(a.info.id.len(), 16);
        let stored: Vec<String> = conn
            .prepare("SELECT token_hash FROM vault_tokens")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(stored.len(), 2);
        for h in &stored {
            assert_ne!(h, &*a.token);
            assert_ne!(h, &*b.token);
        }
        assert!(stored.contains(&to_hex(&token_digest(&a.token))));
        assert!(format!("{a:?}").contains("redacted"));
        assert!(!format!("{a:?}").contains(&*a.token));
    }

    #[test]
    fn invites_mint_uuid_vault_and_bound_hashed_token() {
        let mut conn = open_memory_db().unwrap();
        let (vault, token, id) =
            create_invite(&mut conn, Some(" rcontact "), Some("Brother")).unwrap();
        // RFC 4122 v4 layout.
        let parts: Vec<_> = vault.split('-').map(str::len).collect();
        assert_eq!(parts, [8, 4, 4, 4, 12]);
        assert_eq!(&vault[14..15], "4");
        assert!(matches!(&vault[19..20], "8" | "9" | "a" | "b"));
        assert!(valid_id(&vault));
        assert_eq!(token.len(), 64);
        let d = token_digest(&token);
        assert!(db_token_allows(&conn, &vault, &d).unwrap());
        assert!(!db_token_allows(&conn, "other", &d).unwrap());
        let t = get_token(&conn, &id).unwrap().unwrap();
        assert_eq!(
            (t.vault_id.as_str(), t.label.as_str()),
            (vault.as_str(), "Brother")
        );
        assert_eq!(
            get_vault_meta(&conn, &vault).unwrap(),
            ("rcontact".into(), "Brother".into())
        );
        let (v2, t2, _) = create_invite(&mut conn, None, None).unwrap();
        assert_ne!(v2, vault);
        assert_ne!(*t2, *token);
        assert_eq!(get_vault_meta(&conn, &v2).unwrap(), Default::default());
        // Bad metadata leaves nothing behind.
        let before = active_token_count(&conn).unwrap();
        assert!(create_invite(&mut conn, Some("bad app!"), None).is_err());
        assert!(create_invite(&mut conn, None, Some("bad\nlabel")).is_err());
        assert_eq!(active_token_count(&conn).unwrap(), before);
    }

    #[test]
    fn db_tokens_are_scoped_to_their_vault_and_revocable() {
        let mut conn = open_memory_db().unwrap();
        let a = create_token(&conn, "vault-a", "x").unwrap();
        let d = token_digest(&a.token);
        assert!(db_token_allows(&conn, "vault-a", &d).unwrap());
        assert!(!db_token_allows(&conn, "vault-b", &d).unwrap());
        assert!(!db_token_allows(&conn, "vault-a", &token_digest("nope")).unwrap());
        assert!(get_token(&conn, &a.info.id)
            .unwrap()
            .unwrap()
            .last_used_at
            .is_some());

        let (new, n) = rotate_token(&mut conn, "vault-a", None).unwrap();
        assert_eq!(n, 1);
        assert_eq!(new.info.label, "x", "label carried over");
        assert!(!db_token_allows(&conn, "vault-a", &d).unwrap());
        assert!(db_token_allows(&conn, "vault-a", &token_digest(&new.token)).unwrap());

        revoke_token(&conn, &new.info.id).unwrap();
        assert!(!db_token_allows(&conn, "vault-a", &token_digest(&new.token)).unwrap());
        assert!(matches!(
            revoke_token(&conn, &new.info.id),
            Err(AdminError::TokenAlreadyRevoked(_))
        ));
        assert!(matches!(
            revoke_token(&conn, "missing"),
            Err(AdminError::TokenNotFound(_))
        ));
    }

    #[test]
    fn vault_ids_are_validated() {
        let mut conn = open_memory_db().unwrap();
        for bad in ["", "a/b", "../x", "a b", &"x".repeat(129)] {
            assert!(matches!(
                create_token(&conn, bad, ""),
                Err(AdminError::InvalidVaultId(_))
            ));
            assert!(rotate_token(&mut conn, bad, None).is_err());
            assert!(delete_vault(&mut conn, bad).is_err());
        }
    }

    #[test]
    fn vault_listing_and_delete() {
        let mut conn = open_memory_db().unwrap();
        conn.execute(
            "INSERT INTO envelopes (vault_id, record_id, device_id, updated_at, deleted, ciphertext, received_at)
             VALUES ('v1','r1','d',1,0,x'010203',1000), ('v1','r2','d',1,1,x'01',2000)",
            [],
        )
        .unwrap();
        create_token(&conn, "v2", "pre-sync").unwrap();
        let t = create_token(&conn, "v1", "").unwrap();
        revoke_token(&conn, &t.info.id).unwrap();
        create_token(&conn, "v1", "").unwrap();
        set_vault_meta(&conn, "v1", Some("rContact"), Some("family")).unwrap();
        let v = list_vaults(&conn).unwrap();
        assert_eq!(
            v,
            vec![
                VaultInfo {
                    vault_id: "v1".into(),
                    active_records: 1,
                    tombstones: 1,
                    bytes: 4,
                    last_updated: Some(2000),
                    active_tokens: 1,
                    total_tokens: 2,
                    app: "rContact".into(),
                    note: "family".into(),
                },
                VaultInfo {
                    vault_id: "v2".into(),
                    active_records: 0,
                    tombstones: 0,
                    bytes: 0,
                    last_updated: None,
                    active_tokens: 1,
                    total_tokens: 1,
                    app: String::new(),
                    note: String::new(),
                },
            ]
        );
        assert_eq!(list_tokens(&conn, Some("v1")).unwrap().len(), 2);
        assert!(list_tokens(&conn, Some("v1")).unwrap()[0].is_active());
        assert_eq!(list_tokens(&conn, None).unwrap().len(), 3);
        assert_eq!(delete_vault(&mut conn, "v1").unwrap(), (2, 2));
        assert!(matches!(
            delete_vault(&mut conn, "v1"),
            Err(AdminError::VaultNotFound(_))
        ));
        assert_eq!(list_vaults(&conn).unwrap().len(), 1);
    }

    #[test]
    fn vault_meta_is_optional_validated_and_deleted_with_the_vault() {
        let mut conn = open_memory_db().unwrap();
        assert_eq!(
            get_vault_meta(&conn, "v1").unwrap(),
            (String::new(), String::new())
        );
        // Tagging a vault that has no records or tokens yet makes it visible.
        set_vault_meta(&conn, "v1", Some(" rVaultWiki "), None).unwrap();
        let v = list_vaults(&conn).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].app, "rVaultWiki");
        assert_eq!(v[0].note, "");
        // None keeps a field, Some("") clears it.
        set_vault_meta(&conn, "v1", None, Some("Work notes")).unwrap();
        assert_eq!(
            get_vault_meta(&conn, "v1").unwrap(),
            ("rVaultWiki".into(), "Work notes".into())
        );
        set_vault_meta(&conn, "v1", Some(""), None).unwrap();
        assert_eq!(get_vault_meta(&conn, "v1").unwrap().0, "");
        for bad in ["has space", "a/b", &"x".repeat(MAX_APP_LEN + 1)] {
            assert!(matches!(
                set_vault_meta(&conn, "v1", Some(bad), None),
                Err(AdminError::InvalidMeta(_))
            ));
        }
        assert!(set_vault_meta(&conn, "v1", None, Some("bad\nnote")).is_err());
        assert!(set_vault_meta(&conn, "v1", None, Some(&"n".repeat(MAX_NOTE_LEN + 1))).is_err());
        assert!(matches!(
            set_vault_meta(&conn, "../x", Some("a"), None),
            Err(AdminError::InvalidVaultId(_))
        ));
        assert_eq!(delete_vault(&mut conn, "v1").unwrap(), (0, 0));
        assert!(list_vaults(&conn).unwrap().is_empty());
        // Clearing both fields removes the row entirely.
        set_vault_meta(&conn, "v2", Some("x"), Some("y")).unwrap();
        set_vault_meta(&conn, "v2", Some(""), Some("")).unwrap();
        assert!(list_vaults(&conn).unwrap().is_empty());
    }

    #[test]
    fn formatting() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_ts(1_796_947_200_000), "2026-12-11 00:00 UTC");
        assert_eq!(fmt_ts(951_782_400_000 + 3_660_000), "2000-02-29 01:01 UTC");
        assert_eq!(fmt_bytes(10), "10 B");
        assert_eq!(fmt_bytes(2048), "2.0 KiB");
        assert_eq!(fmt_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(from_hex32(&to_hex(&[7u8; 32])), Some([7u8; 32]));
        assert_eq!(from_hex32("zz"), None);
    }
}
