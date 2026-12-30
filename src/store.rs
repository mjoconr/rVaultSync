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

/// Default lifetime of a member invite (7 days).
pub const DEFAULT_INVITE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Shortest member-invite lifetime (1 minute).
pub const MIN_INVITE_TTL_MS: i64 = 60_000;
/// Longest member-invite lifetime (30 days).
pub const MAX_INVITE_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// Max active (non-revoked) member tokens on one vault.
pub const MAX_MEMBER_TOKENS_PER_VAULT: i64 = 64;
/// Max unredeemed, unexpired member invites on one vault.
pub const MAX_OPEN_INVITES_PER_VAULT: i64 = 32;
/// Prefix of a vault-scoped member invite code.
pub const MEMBER_INVITE_PREFIX: &str = "rvault-join:v1:";

/// Errors from admin operations (CLI / TUI) and provisioning.
#[derive(Debug)]
pub enum AdminError {
    InvalidVaultId(String),
    TokenNotFound(String),
    TokenAlreadyRevoked(String),
    VaultNotFound(String),
    InvalidMeta(String),
    InvalidRole(String),
    CreatorTokenNotFound(String),
    CreatorTokenAlreadyRevoked(String),
    InviteNotFound(String),
    InviteAlreadyClosed(String),
    VaultExists(String),
    QuotaExceeded(String),
    LimitReached(String),
    Forbidden(String),
    VaultWiped(String),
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
            Self::InvalidRole(r) => write!(f, "invalid role {r:?} (want owner or member)"),
            Self::CreatorTokenNotFound(t) => write!(f, "no creator token with id {t:?}"),
            Self::CreatorTokenAlreadyRevoked(t) => {
                write!(f, "creator token {t} is already revoked")
            }
            Self::InviteNotFound(t) => write!(f, "no member invite with id {t:?}"),
            Self::InviteAlreadyClosed(t) => {
                write!(f, "member invite {t} is already redeemed or revoked")
            }
            Self::VaultExists(v) => write!(f, "vault {v:?} already exists"),
            Self::QuotaExceeded(m) | Self::LimitReached(m) | Self::Forbidden(m) => write!(f, "{m}"),
            Self::VaultWiped(v) => write!(f, "vault {v:?} has been wiped"),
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

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn from_hex32(s: &str) -> Option<[u8; 32]> {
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
/// Max length (chars) of a token or invite label.
pub const MAX_LABEL_LEN: usize = 200;

/// Per-vault capability of a database sync token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRole {
    /// Sync plus mint/list/revoke members and member invites for this vault.
    Owner,
    /// Sync only, on this vault.
    Member,
}

impl TokenRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Member => "member",
        }
    }

    pub fn parse(s: &str) -> AdminResult<Self> {
        match s.trim() {
            "owner" => Ok(Self::Owner),
            "member" => Ok(Self::Member),
            other => Err(AdminError::InvalidRole(other.to_string())),
        }
    }
}

impl std::fmt::Display for TokenRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names.iter().any(|n| n == column))
}

/// Create the `vault_tokens` and `vault_meta` tables if missing, add the
/// `role` column on older databases, and create creator-token / member-invite
/// tables. Idempotent and purely additive, so it is safe on databases written
/// by `rcontact-sync-server` v0.2/v0.3 and `rvaultwiki-sync-server`.
///
/// Existing vault tokens receive `role = owner`: they were issued by the
/// server administrator (or an admin invite) to the vault's primary user, and
/// defaulting them to owner keeps sync working while letting that user share
/// the vault without another SSH step.
pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS vault_tokens (
             id TEXT PRIMARY KEY,
             vault_id TEXT NOT NULL,
             label TEXT NOT NULL DEFAULT '',
             token_hash TEXT NOT NULL UNIQUE,
             created_at INTEGER NOT NULL,
             last_used_at INTEGER,
             revoked_at INTEGER,
             role TEXT NOT NULL DEFAULT 'owner'
         );
         CREATE INDEX IF NOT EXISTS idx_tokens_vault ON vault_tokens(vault_id, revoked_at);
         CREATE TABLE IF NOT EXISTS vault_meta (
             vault_id TEXT PRIMARY KEY,
             app TEXT NOT NULL DEFAULT '',
             note TEXT NOT NULL DEFAULT '',
             updated_at INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS creator_tokens (
             id TEXT PRIMARY KEY,
             label TEXT NOT NULL DEFAULT '',
             token_hash TEXT NOT NULL UNIQUE,
             created_at INTEGER NOT NULL,
             last_used_at INTEGER,
             revoked_at INTEGER,
             expires_at INTEGER,
             max_vaults INTEGER
         );
         CREATE TABLE IF NOT EXISTS creator_vaults (
             vault_id TEXT PRIMARY KEY,
             creator_id TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_creator_vaults_creator ON creator_vaults(creator_id);
         CREATE TABLE IF NOT EXISTS member_invites (
             id TEXT PRIMARY KEY,
             vault_id TEXT NOT NULL,
             label TEXT NOT NULL DEFAULT '',
             code_hash TEXT NOT NULL UNIQUE,
             created_at INTEGER NOT NULL,
             expires_at INTEGER NOT NULL,
             redeemed_at INTEGER,
             revoked_at INTEGER,
             created_by TEXT NOT NULL DEFAULT ''
         );
         CREATE INDEX IF NOT EXISTS idx_member_invites_vault
             ON member_invites(vault_id, redeemed_at, revoked_at);
         CREATE TABLE IF NOT EXISTS wiped_vaults (
             vault_id TEXT PRIMARY KEY,
             wiped_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS invite_bundles (
             id TEXT PRIMARY KEY,
             creator_id TEXT NOT NULL,
             app TEXT NOT NULL DEFAULT '',
             label TEXT NOT NULL DEFAULT '',
             state TEXT NOT NULL,
             salt BLOB,
             kdf_m INTEGER,
             kdf_t INTEGER,
             kdf_p INTEGER,
             auth_hash TEXT,
             server_secret TEXT,
             ciphertext BLOB,
             created_at INTEGER NOT NULL,
             expires_at INTEGER NOT NULL,
             attempts INTEGER NOT NULL DEFAULT 0,
             issued_at INTEGER,
             closed_at INTEGER,
             retry_hash TEXT,
             token_hash TEXT,
             personal_vault_id TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_invite_bundles_creator
             ON invite_bundles(creator_id, state);
         CREATE TABLE IF NOT EXISTS invite_bundle_invites (
             bundle_id TEXT NOT NULL,
             vault_id TEXT NOT NULL,
             invite_id TEXT NOT NULL,
             PRIMARY KEY (bundle_id, invite_id)
         );",
    )?;
    if !table_has_column(conn, "vault_tokens", "role")? {
        conn.execute(
            "ALTER TABLE vault_tokens ADD COLUMN role TEXT NOT NULL DEFAULT 'owner'",
            [],
        )?;
    }
    Ok(())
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
    pub role: TokenRole,
}

/// One row of `creator_tokens` (never includes the token itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatorTokenInfo {
    pub id: String,
    pub label: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub max_vaults: Option<i64>,
    pub vaults_created: i64,
}

impl CreatorTokenInfo {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|e| e > now_ms())
    }
}

/// A freshly issued creator token. `token` is the only copy of the plaintext.
pub struct NewCreatorToken {
    pub info: CreatorTokenInfo,
    pub token: Zeroizing<String>,
}

impl std::fmt::Debug for NewCreatorToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewCreatorToken")
            .field("info", &self.info)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// One row of `member_invites` (never includes the invite code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberInviteInfo {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub redeemed_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl MemberInviteInfo {
    pub fn is_open(&self) -> bool {
        self.redeemed_at.is_none() && self.revoked_at.is_none() && self.expires_at > now_ms()
    }
}

/// A freshly minted member invite. `code` is the only copy of the plaintext.
pub struct NewMemberInvite {
    pub info: MemberInviteInfo,
    pub code: Zeroizing<String>,
}

impl std::fmt::Debug for NewMemberInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewMemberInvite")
            .field("info", &self.info)
            .field("code", &"<redacted>")
            .finish()
    }
}

/// Result of matching a presented Bearer token against `vault_tokens`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DbTokenAuth {
    pub id: String,
    pub role: TokenRole,
    pub label: String,
}

/// Outcome of looking up a presented vault token, including revoked and wiped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VaultAccess {
    Active(DbTokenAuth),
    TokenRevoked,
    VaultWiped { wiped_at: i64 },
    Unknown,
}

/// Persistent tombstone written when a vault is wiped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WipeInfo {
    pub vault_id: String,
    pub wiped_at: i64,
    pub envelopes: usize,
    pub tokens: usize,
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

/// Normalise a token / invite label: trimmed, no control characters, ≤ 200 chars.
pub fn clean_label(label: &str) -> AdminResult<String> {
    let label = label.trim();
    if label.chars().count() > MAX_LABEL_LEN || label.chars().any(char::is_control) {
        return Err(AdminError::InvalidMeta(format!(
            "invalid label (up to {MAX_LABEL_LEN} chars, no control characters)"
        )));
    }
    Ok(label.to_string())
}

pub(crate) fn random_hex32() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    sys_rng().fill_bytes(raw.as_mut());
    Zeroizing::new(to_hex(raw.as_ref()))
}

pub(crate) fn random_id() -> String {
    let mut id_raw = [0u8; 8];
    sys_rng().fill_bytes(&mut id_raw);
    to_hex(&id_raw)
}

fn insert_token(
    conn: &Connection,
    vault_id: &str,
    label: &str,
    role: TokenRole,
) -> AdminResult<NewToken> {
    let token = random_hex32();
    let info = TokenInfo {
        id: random_id(),
        vault_id: vault_id.to_string(),
        label: clean_label(label)?,
        created_at: now_ms(),
        last_used_at: None,
        revoked_at: None,
        role,
    };
    conn.execute(
        "INSERT INTO vault_tokens (id, vault_id, label, token_hash, created_at, role)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            info.id,
            info.vault_id,
            info.label,
            to_hex(&token_digest(&token)),
            info.created_at,
            info.role.as_str()
        ],
    )?;
    Ok(NewToken { info, token })
}

/// Issue a new **owner** token for `vault_id` (the vault need not have synced yet).
/// Admin-issued tokens default to owner so existing CLI / TUI behaviour is unchanged.
pub fn create_token(conn: &Connection, vault_id: &str, label: &str) -> AdminResult<NewToken> {
    create_token_with_role(conn, vault_id, label, TokenRole::Owner)
}

/// Issue a new token for `vault_id` with an explicit role.
pub fn create_token_with_role(
    conn: &Connection,
    vault_id: &str,
    label: &str,
    role: TokenRole,
) -> AdminResult<NewToken> {
    check_vault(vault_id)?;
    refuse_if_wiped(conn, vault_id)?;
    insert_token(conn, vault_id, label, role)
}

/// OS entropy source (infallible wrapper: a failing OS RNG aborts via panic).
pub(crate) fn sys_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// A random RFC 4122 version-4 UUID from the OS CSPRNG.
pub(crate) fn uuid_v4() -> String {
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
    let new = insert_token(&tx, &vault_id, label.unwrap_or(""), TokenRole::Owner)?;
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
    refuse_if_wiped(conn, vault_id)?;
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
    let new = insert_token(&tx, vault_id, &label, TokenRole::Owner)?;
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
    let role_s: String = r.get(6)?;
    let role = TokenRole::parse(&role_s).unwrap_or(TokenRole::Member);
    Ok(TokenInfo {
        id: r.get(0)?,
        vault_id: r.get(1)?,
        label: r.get(2)?,
        created_at: r.get(3)?,
        last_used_at: r.get(4)?,
        revoked_at: r.get(5)?,
        role,
    })
}

const TOKEN_COLS: &str = "id, vault_id, label, created_at, last_used_at, revoked_at, role";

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
    let invites = tx.execute(
        "DELETE FROM member_invites WHERE vault_id = ?1",
        params![vault_id],
    )?;
    tx.execute(
        "DELETE FROM creator_vaults WHERE vault_id = ?1",
        params![vault_id],
    )?;
    if envs == 0 && toks == 0 && meta == 0 && invites == 0 {
        return Err(AdminError::VaultNotFound(vault_id.to_string()));
    }
    tx.commit()?;
    Ok((envs, toks))
}

fn touch_last_used(conn: &Connection, table: &str, id: &str, last: Option<i64>) {
    let now = now_ms();
    if last.is_none_or(|l| now - l >= LAST_USED_GRANULARITY_MS) {
        // Best effort: a busy DB must not turn a valid token into a 500.
        if let Err(e) = conn.execute(
            &format!("UPDATE {table} SET last_used_at = ?2 WHERE id = ?1"),
            params![id, now],
        ) {
            tracing::warn!("could not record token use: {e}");
        }
    }
}

/// HTTP auth: match `digest` against an active DB token for `vault_id`.
/// Every active hash for the vault is compared in constant time.
pub(crate) fn db_token_auth(
    conn: &Connection,
    vault_id: &str,
    digest: &[u8; 32],
) -> rusqlite::Result<Option<DbTokenAuth>> {
    match db_token_status(conn, vault_id, digest)? {
        VaultAccess::Active(info) => Ok(Some(info)),
        _ => Ok(None),
    }
}

/// HTTP auth: does `digest` match an active DB token for `vault_id`?
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn db_token_allows(
    conn: &Connection,
    vault_id: &str,
    digest: &[u8; 32],
) -> rusqlite::Result<bool> {
    Ok(db_token_auth(conn, vault_id, digest)?.is_some())
}

/// Look up `digest` against every token of `vault_id`, including revoked rows.
/// A match on another vault is treated as unknown so callers cannot probe.
pub(crate) fn db_token_status(
    conn: &Connection,
    vault_id: &str,
    digest: &[u8; 32],
) -> rusqlite::Result<VaultAccess> {
    use subtle::ConstantTimeEq;
    let wiped_at = vault_wiped_at(conn, vault_id)?;
    let mut stmt = conn.prepare_cached(
        "SELECT id, token_hash, last_used_at, role, label, revoked_at FROM vault_tokens
         WHERE vault_id = ?1",
    )?;
    let rows = stmt
        .query_map(params![vault_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    struct TokenMatch {
        id: String,
        last_used_at: Option<i64>,
        role: TokenRole,
        label: String,
        revoked_at: Option<i64>,
    }
    let mut matched: Option<TokenMatch> = None;
    for (id, hash, last, role_s, label, revoked_at) in rows {
        let Some(stored) = from_hex32(&hash) else {
            continue;
        };
        if bool::from(stored.ct_eq(digest)) && matched.is_none() {
            let role = TokenRole::parse(&role_s).unwrap_or(TokenRole::Member);
            matched = Some(TokenMatch {
                id,
                last_used_at: last,
                role,
                label,
                revoked_at,
            });
        }
    }
    let Some(TokenMatch {
        id,
        last_used_at: last,
        role,
        label,
        revoked_at,
    }) = matched
    else {
        return Ok(VaultAccess::Unknown);
    };
    if let Some(wiped_at) = wiped_at {
        return Ok(VaultAccess::VaultWiped { wiped_at });
    }
    if revoked_at.is_some() {
        return Ok(VaultAccess::TokenRevoked);
    }
    touch_last_used(conn, "vault_tokens", &id, last);
    Ok(VaultAccess::Active(DbTokenAuth { id, role, label }))
}

/// When a vault is wiped, an env/flag token that still matches it must also
/// see `vault_wiped` rather than succeeding or looking unknown.
pub(crate) fn vault_wiped_at(conn: &Connection, vault_id: &str) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT wiped_at FROM wiped_vaults WHERE vault_id = ?1",
        params![vault_id],
        |r| r.get(0),
    )
    .optional()
}

pub(crate) fn vault_is_wiped(conn: &Connection, vault_id: &str) -> AdminResult<bool> {
    Ok(vault_wiped_at(conn, vault_id)?.is_some())
}

fn refuse_if_wiped(conn: &Connection, vault_id: &str) -> AdminResult<()> {
    if vault_is_wiped(conn, vault_id)? {
        Err(AdminError::VaultWiped(vault_id.to_string()))
    } else {
        Ok(())
    }
}

/// Owner/admin wipe: delete envelopes, revoke every token and unredeemed
/// invite, drop metadata, and record a persistent tombstone. Tokens stay as
/// revoked rows so a later request with a previously valid token can be told
/// `vault_wiped` instead of looking like an unknown credential.
pub fn wipe_vault(conn: &mut Connection, vault_id: &str) -> AdminResult<WipeInfo> {
    check_vault(vault_id)?;
    if let Some(wiped_at) = vault_wiped_at(conn, vault_id)? {
        return Ok(WipeInfo {
            vault_id: vault_id.to_string(),
            wiped_at,
            envelopes: 0,
            tokens: 0,
        });
    }
    let tx = conn.transaction()?;
    let envelopes = tx.execute(
        "DELETE FROM envelopes WHERE vault_id = ?1",
        params![vault_id],
    )?;
    let now = now_ms();
    let tokens = tx.execute(
        "UPDATE vault_tokens SET revoked_at = ?2 WHERE vault_id = ?1 AND revoked_at IS NULL",
        params![vault_id, now],
    )?;
    let invites = tx.execute(
        "UPDATE member_invites SET revoked_at = ?2
         WHERE vault_id = ?1 AND revoked_at IS NULL AND redeemed_at IS NULL",
        params![vault_id, now],
    )?;
    let meta = tx.execute(
        "DELETE FROM vault_meta WHERE vault_id = ?1",
        params![vault_id],
    )?;
    let remaining_tokens: i64 = tx.query_row(
        "SELECT COUNT(*) FROM vault_tokens WHERE vault_id = ?1",
        params![vault_id],
        |r| r.get(0),
    )?;
    if envelopes == 0 && tokens == 0 && invites == 0 && meta == 0 && remaining_tokens == 0 {
        return Err(AdminError::VaultNotFound(vault_id.to_string()));
    }
    tx.execute(
        "INSERT INTO wiped_vaults (vault_id, wiped_at) VALUES (?1, ?2)",
        params![vault_id, now],
    )?;
    tx.commit()?;
    Ok(WipeInfo {
        vault_id: vault_id.to_string(),
        wiped_at: now,
        envelopes,
        tokens,
    })
}

/// True if `digest` matches any active vault sync token (any vault). Used so
/// `POST /v1/vaults` can answer 403 for a vault token and 401 for garbage.
pub(crate) fn any_vault_token_matches(
    conn: &Connection,
    digest: &[u8; 32],
) -> rusqlite::Result<bool> {
    use subtle::ConstantTimeEq;
    let mut stmt =
        conn.prepare_cached("SELECT token_hash FROM vault_tokens WHERE revoked_at IS NULL")?;
    let hashes = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut found = false;
    for hash in hashes {
        let Some(stored) = from_hex32(&hash) else {
            continue;
        };
        if bool::from(stored.ct_eq(digest)) {
            found = true;
        }
    }
    Ok(found)
}

pub(crate) fn vault_occupied(conn: &Connection, vault_id: &str) -> AdminResult<bool> {
    let n: i64 = conn.query_row(
        "SELECT
             (SELECT COUNT(*) FROM envelopes WHERE vault_id = ?1) +
             (SELECT COUNT(*) FROM vault_tokens WHERE vault_id = ?1) +
             (SELECT COUNT(*) FROM vault_meta WHERE vault_id = ?1) +
             (SELECT COUNT(*) FROM member_invites WHERE vault_id = ?1) +
             (SELECT COUNT(*) FROM creator_vaults WHERE vault_id = ?1)",
        params![vault_id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

fn count_active_members(conn: &Connection, vault_id: &str) -> AdminResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM vault_tokens
         WHERE vault_id = ?1 AND revoked_at IS NULL AND role = 'member'",
        params![vault_id],
        |r| r.get(0),
    )?)
}

fn count_open_invites(conn: &Connection, vault_id: &str) -> AdminResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM member_invites
         WHERE vault_id = ?1 AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?2",
        params![vault_id, now_ms()],
        |r| r.get(0),
    )?)
}

fn row_to_creator(r: &rusqlite::Row<'_>) -> rusqlite::Result<CreatorTokenInfo> {
    Ok(CreatorTokenInfo {
        id: r.get(0)?,
        label: r.get(1)?,
        created_at: r.get(2)?,
        last_used_at: r.get(3)?,
        revoked_at: r.get(4)?,
        expires_at: r.get(5)?,
        max_vaults: r.get(6)?,
        vaults_created: r.get(7)?,
    })
}

const CREATOR_COLS: &str =
    "c.id, c.label, c.created_at, c.last_used_at, c.revoked_at, c.expires_at, c.max_vaults,
     (SELECT COUNT(*) FROM creator_vaults v WHERE v.creator_id = c.id)";

/// Issue a creator token. Optional `expires_at` (Unix ms) and `max_vaults` quota.
pub fn create_creator_token(
    conn: &Connection,
    label: &str,
    expires_at: Option<i64>,
    max_vaults: Option<i64>,
) -> AdminResult<NewCreatorToken> {
    if let Some(n) = max_vaults {
        if n < 1 {
            return Err(AdminError::InvalidMeta(
                "max vaults must be at least 1".into(),
            ));
        }
    }
    if let Some(exp) = expires_at {
        if exp <= now_ms() {
            return Err(AdminError::InvalidMeta(
                "creator token expiry must be in the future".into(),
            ));
        }
    }
    let token = random_hex32();
    let id = random_id();
    let created_at = now_ms();
    let label = clean_label(label)?;
    conn.execute(
        "INSERT INTO creator_tokens (id, label, token_hash, created_at, expires_at, max_vaults)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            label,
            to_hex(&token_digest(&token)),
            created_at,
            expires_at,
            max_vaults
        ],
    )?;
    let info = get_creator_token(conn, &id)?.expect("just inserted");
    Ok(NewCreatorToken { info, token })
}

pub fn get_creator_token(conn: &Connection, id: &str) -> AdminResult<Option<CreatorTokenInfo>> {
    Ok(conn
        .query_row(
            &format!("SELECT {CREATOR_COLS} FROM creator_tokens c WHERE c.id = ?1"),
            params![id],
            row_to_creator,
        )
        .optional()?)
}

/// All creator tokens: active first, newest first. Never includes secrets.
pub fn list_creator_tokens(conn: &Connection) -> AdminResult<Vec<CreatorTokenInfo>> {
    let sql = format!(
        "SELECT {CREATOR_COLS} FROM creator_tokens c
         ORDER BY c.revoked_at IS NOT NULL, c.created_at DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map([], row_to_creator)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn revoke_creator_token(conn: &mut Connection, id: &str) -> AdminResult<CreatorTokenInfo> {
    let info =
        get_creator_token(conn, id)?.ok_or_else(|| AdminError::CreatorTokenNotFound(id.into()))?;
    if info.revoked_at.is_some() {
        return Err(AdminError::CreatorTokenAlreadyRevoked(info.id));
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE creator_tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
        params![id, now_ms()],
    )?;
    crate::bundle::close_creator_bundles(&tx, id)?;
    tx.commit()?;
    Ok(get_creator_token(conn, id)?.unwrap_or(info))
}

/// Insert an owner token whose SHA-256 digest is already known. Used when a
/// member device generated the token and sent only the hash.
pub(crate) fn insert_owner_token_hash(
    conn: &Connection,
    vault_id: &str,
    label: &str,
    token_hash_hex: &str,
) -> AdminResult<String> {
    check_vault(vault_id)?;
    refuse_if_wiped(conn, vault_id)?;
    if from_hex32(token_hash_hex).is_none() {
        return Err(AdminError::InvalidMeta(
            "token hash must be 64 hex characters".into(),
        ));
    }
    let id = random_id();
    conn.execute(
        "INSERT INTO vault_tokens (id, vault_id, label, token_hash, created_at, role)
         VALUES (?1, ?2, ?3, ?4, ?5, 'owner')",
        params![id, vault_id, clean_label(label)?, token_hash_hex, now_ms()],
    )?;
    Ok(id)
}

/// Match a presented Bearer token against active, unexpired creator tokens.
pub(crate) fn creator_token_auth(
    conn: &Connection,
    digest: &[u8; 32],
) -> rusqlite::Result<Option<CreatorTokenInfo>> {
    use subtle::ConstantTimeEq;
    let now = now_ms();
    let mut stmt = conn.prepare_cached(
        "SELECT id, token_hash, last_used_at, expires_at FROM creator_tokens
         WHERE revoked_at IS NULL",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let mut matched: Option<(String, Option<i64>)> = None;
    for (id, hash, last, expires) in rows {
        if expires.is_some_and(|e| e <= now) {
            continue;
        }
        let Some(stored) = from_hex32(&hash) else {
            continue;
        };
        if bool::from(stored.ct_eq(digest)) && matched.is_none() {
            matched = Some((id, last));
        }
    }
    let Some((id, last)) = matched else {
        return Ok(None);
    };
    touch_last_used(conn, "creator_tokens", &id, last);
    match get_creator_token(conn, &id) {
        Ok(v) => Ok(v),
        Err(AdminError::Db(e)) => Err(e),
        Err(_) => Ok(None),
    }
}

/// Provision a new vault for a creator token and issue its owner sync token.
pub fn provision_vault(
    conn: &mut Connection,
    creator_id: &str,
    vault_id: Option<&str>,
    label: &str,
) -> AdminResult<(String, NewToken)> {
    let creator = get_creator_token(conn, creator_id)?
        .ok_or_else(|| AdminError::CreatorTokenNotFound(creator_id.into()))?;
    if !creator.is_active() {
        return Err(AdminError::Forbidden("creator token is not active".into()));
    }
    let vault_id = match vault_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => {
            check_vault(id)?;
            id.to_string()
        }
        None => uuid_v4(),
    };
    if vault_is_wiped(conn, &vault_id)? || vault_occupied(conn, &vault_id)? {
        return Err(AdminError::VaultExists(vault_id));
    }
    if let Some(max) = creator.max_vaults {
        let reserved = crate::bundle::open_bundle_reservations(conn, creator_id)?;
        if creator.vaults_created + reserved >= max {
            return Err(AdminError::QuotaExceeded(
                "creator token vault quota reached".into(),
            ));
        }
    }
    let tx = conn.transaction()?;
    if vault_occupied(&tx, &vault_id)? {
        return Err(AdminError::VaultExists(vault_id));
    }
    let new = insert_token(&tx, &vault_id, label, TokenRole::Owner)?;
    tx.execute(
        "INSERT INTO creator_vaults (vault_id, creator_id, created_at) VALUES (?1, ?2, ?3)",
        params![vault_id, creator_id, now_ms()],
    )?;
    tx.commit()?;
    Ok((vault_id, new))
}

fn row_to_invite(r: &rusqlite::Row<'_>) -> rusqlite::Result<MemberInviteInfo> {
    Ok(MemberInviteInfo {
        id: r.get(0)?,
        vault_id: r.get(1)?,
        label: r.get(2)?,
        created_at: r.get(3)?,
        expires_at: r.get(4)?,
        redeemed_at: r.get(5)?,
        revoked_at: r.get(6)?,
    })
}

const INVITE_COLS: &str = "id, vault_id, label, created_at, expires_at, redeemed_at, revoked_at";

/// Mint a one-time member invite for `vault_id`. `ttl_ms` defaults to 7 days.
pub fn create_member_invite(
    conn: &Connection,
    vault_id: &str,
    label: &str,
    ttl_ms: Option<i64>,
    created_by: &str,
) -> AdminResult<NewMemberInvite> {
    check_vault(vault_id)?;
    refuse_if_wiped(conn, vault_id)?;
    let ttl = ttl_ms.unwrap_or(DEFAULT_INVITE_TTL_MS);
    if !(MIN_INVITE_TTL_MS..=MAX_INVITE_TTL_MS).contains(&ttl) {
        return Err(AdminError::InvalidMeta(format!(
            "invite lifetime must be between {MIN_INVITE_TTL_MS} and {MAX_INVITE_TTL_MS} ms"
        )));
    }
    if count_open_invites(conn, vault_id)? >= MAX_OPEN_INVITES_PER_VAULT {
        return Err(AdminError::LimitReached(
            "too many open member invites for this vault".into(),
        ));
    }
    let raw = random_hex32();
    let code = Zeroizing::new(format!("{MEMBER_INVITE_PREFIX}{}", raw.as_str()));
    let info = MemberInviteInfo {
        id: random_id(),
        vault_id: vault_id.to_string(),
        label: clean_label(label)?,
        created_at: now_ms(),
        expires_at: now_ms() + ttl,
        redeemed_at: None,
        revoked_at: None,
    };
    conn.execute(
        "INSERT INTO member_invites
             (id, vault_id, label, code_hash, created_at, expires_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            info.id,
            info.vault_id,
            info.label,
            to_hex(&token_digest(&code)),
            info.created_at,
            info.expires_at,
            created_by
        ],
    )?;
    Ok(NewMemberInvite { info, code })
}

fn invite_secret(code: &str) -> String {
    let trimmed: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(rest) = trimmed.strip_prefix(MEMBER_INVITE_PREFIX) {
        format!("{MEMBER_INVITE_PREFIX}{rest}")
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("{MEMBER_INVITE_PREFIX}{trimmed}")
    } else {
        trimmed
    }
}

/// Redeem a one-time member invite for a member sync token.
pub fn redeem_member_invite(
    conn: &mut Connection,
    code: &str,
    label: Option<&str>,
) -> AdminResult<(String, NewToken)> {
    let presented = invite_secret(code);
    if presented.is_empty() {
        return Err(AdminError::Forbidden("invalid invite".into()));
    }
    let digest = token_digest(&presented);
    let tx = conn.transaction()?;
    let mut stmt = tx.prepare(
        "SELECT id, vault_id, label, code_hash, expires_at, redeemed_at, revoked_at
         FROM member_invites",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, Option<i64>>(6)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    use subtle::ConstantTimeEq;
    let mut matched: Option<(String, String, String)> = None;
    let now = now_ms();
    for (id, vault_id, invite_label, hash, expires, redeemed, revoked) in rows {
        let Some(stored) = from_hex32(&hash) else {
            continue;
        };
        if bool::from(stored.ct_eq(&digest)) && matched.is_none() {
            if redeemed.is_some() || revoked.is_some() || expires <= now {
                return Err(AdminError::Forbidden("invalid invite".into()));
            }
            matched = Some((id, vault_id, invite_label));
        }
    }
    let Some((id, vault_id, invite_label)) = matched else {
        return Err(AdminError::Forbidden("invalid invite".into()));
    };
    if count_active_members(&tx, &vault_id)? >= MAX_MEMBER_TOKENS_PER_VAULT {
        return Err(AdminError::LimitReached(
            "too many member tokens for this vault".into(),
        ));
    }
    let token_label = match label {
        Some(l) if !l.trim().is_empty() => l,
        _ => invite_label.as_str(),
    };
    let new = insert_token(&tx, &vault_id, token_label, TokenRole::Member)?;
    let updated = tx.execute(
        "UPDATE member_invites SET redeemed_at = ?2
         WHERE id = ?1 AND redeemed_at IS NULL AND revoked_at IS NULL",
        params![id, now],
    )?;
    if updated != 1 {
        return Err(AdminError::Forbidden("invalid invite".into()));
    }
    tx.commit()?;
    Ok((vault_id, new))
}

pub fn get_member_invite(conn: &Connection, id: &str) -> AdminResult<Option<MemberInviteInfo>> {
    Ok(conn
        .query_row(
            &format!("SELECT {INVITE_COLS} FROM member_invites WHERE id = ?1"),
            params![id],
            row_to_invite,
        )
        .optional()?)
}

pub fn list_member_invites(
    conn: &Connection,
    vault_id: &str,
) -> AdminResult<Vec<MemberInviteInfo>> {
    check_vault(vault_id)?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {INVITE_COLS} FROM member_invites WHERE vault_id = ?1
         ORDER BY revoked_at IS NOT NULL, redeemed_at IS NOT NULL, created_at DESC"
    ))?;
    let rows = stmt
        .query_map(params![vault_id], row_to_invite)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Revoke an unredeemed member invite that belongs to `vault_id`.
pub fn revoke_member_invite(
    conn: &Connection,
    vault_id: &str,
    invite_id: &str,
) -> AdminResult<MemberInviteInfo> {
    check_vault(vault_id)?;
    let info = get_member_invite(conn, invite_id)?
        .ok_or_else(|| AdminError::InviteNotFound(invite_id.into()))?;
    if info.vault_id != vault_id {
        // Same error as a missing invite: do not leak another vault's ids.
        return Err(AdminError::InviteNotFound(invite_id.into()));
    }
    if info.redeemed_at.is_some() || info.revoked_at.is_some() {
        return Err(AdminError::InviteAlreadyClosed(info.id));
    }
    conn.execute(
        "UPDATE member_invites SET revoked_at = ?2
         WHERE id = ?1 AND vault_id = ?3 AND revoked_at IS NULL AND redeemed_at IS NULL",
        params![invite_id, now_ms(), vault_id],
    )?;
    Ok(get_member_invite(conn, invite_id)?.unwrap_or(info))
}

/// Mint a member token for `vault_id` (owner HTTP path).
pub fn mint_member_token(conn: &Connection, vault_id: &str, label: &str) -> AdminResult<NewToken> {
    check_vault(vault_id)?;
    refuse_if_wiped(conn, vault_id)?;
    if count_active_members(conn, vault_id)? >= MAX_MEMBER_TOKENS_PER_VAULT {
        return Err(AdminError::LimitReached(
            "too many member tokens for this vault".into(),
        ));
    }
    insert_token(conn, vault_id, label, TokenRole::Member)
}

/// Revoke a **member** token that belongs to `vault_id`. Owner tokens and
/// tokens of other vaults are refused without revealing whether they exist.
pub fn revoke_member_token(
    conn: &Connection,
    vault_id: &str,
    token_id: &str,
) -> AdminResult<TokenInfo> {
    check_vault(vault_id)?;
    let info =
        get_token(conn, token_id)?.ok_or_else(|| AdminError::TokenNotFound(token_id.into()))?;
    if info.vault_id != vault_id || info.role != TokenRole::Member {
        return Err(AdminError::TokenNotFound(token_id.into()));
    }
    if !info.is_active() {
        return Err(AdminError::TokenAlreadyRevoked(info.id));
    }
    conn.execute(
        "UPDATE vault_tokens SET revoked_at = ?2
         WHERE id = ?1 AND vault_id = ?3 AND role = 'member' AND revoked_at IS NULL",
        params![token_id, now_ms(), vault_id],
    )?;
    Ok(get_token(conn, token_id)?.unwrap_or(info))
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
            (t.vault_id.as_str(), t.label.as_str(), t.role),
            (vault.as_str(), "Brother", TokenRole::Owner)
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
        assert_eq!(
            db_token_status(&conn, "vault-a", &token_digest(&new.token)).unwrap(),
            VaultAccess::TokenRevoked
        );
        assert_eq!(
            db_token_status(&conn, "vault-b", &token_digest(&new.token)).unwrap(),
            VaultAccess::Unknown
        );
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

    #[test]
    fn existing_tokens_migrate_to_owner_and_keep_working() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pre-role.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE vault_tokens (
                     id TEXT PRIMARY KEY,
                     vault_id TEXT NOT NULL,
                     label TEXT NOT NULL DEFAULT '',
                     token_hash TEXT NOT NULL UNIQUE,
                     created_at INTEGER NOT NULL,
                     last_used_at INTEGER,
                     revoked_at INTEGER
                 );
                 INSERT INTO vault_tokens (id, vault_id, label, token_hash, created_at)
                 VALUES ('00112233aabbccdd', 'vault-a', 'Laptop',
                         'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1);",
            )
            .unwrap();
        }
        let conn = crate::open_db(&path).unwrap();
        assert!(table_has_column(&conn, "vault_tokens", "role").unwrap());
        let t = get_token(&conn, "00112233aabbccdd").unwrap().unwrap();
        assert_eq!(t.role, TokenRole::Owner);
        assert_eq!(t.label, "Laptop");
        // Re-opening is idempotent.
        drop(conn);
        let conn = crate::open_db(&path).unwrap();
        assert_eq!(
            get_token(&conn, "00112233aabbccdd").unwrap().unwrap().role,
            TokenRole::Owner
        );
    }

    #[test]
    fn creator_tokens_provision_owner_vaults_with_quota() {
        let mut conn = open_memory_db().unwrap();
        let creator = create_creator_token(&conn, "Alice phone", None, Some(1)).unwrap();
        assert_eq!(creator.token.len(), 64);
        assert_eq!(creator.info.vaults_created, 0);
        let listed = list_creator_tokens(&conn).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].label, "Alice phone");
        assert!(!format!("{creator:?}").contains(&*creator.token));

        let d = token_digest(&creator.token);
        assert!(creator_token_auth(&conn, &d).unwrap().is_some());

        let (vault, owner) =
            provision_vault(&mut conn, &creator.info.id, None, "Company Vault").unwrap();
        assert!(valid_id(&vault));
        assert_eq!(owner.info.role, TokenRole::Owner);
        assert!(db_token_allows(&conn, &vault, &token_digest(&owner.token)).unwrap());
        assert_eq!(
            get_creator_token(&conn, &creator.info.id)
                .unwrap()
                .unwrap()
                .vaults_created,
            1
        );
        assert!(matches!(
            provision_vault(&mut conn, &creator.info.id, None, ""),
            Err(AdminError::QuotaExceeded(_))
        ));
        assert!(matches!(
            provision_vault(&mut conn, &creator.info.id, Some(&vault), ""),
            Err(AdminError::VaultExists(_))
        ));

        revoke_creator_token(&mut conn, &creator.info.id).unwrap();
        assert!(creator_token_auth(&conn, &d).unwrap().is_none());
        assert!(matches!(
            revoke_creator_token(&mut conn, &creator.info.id),
            Err(AdminError::CreatorTokenAlreadyRevoked(_))
        ));
    }

    #[test]
    fn member_invite_redeems_once_and_stays_vault_scoped() {
        let mut conn = open_memory_db().unwrap();
        let owner = create_token(&conn, "vault-a", "Alice").unwrap();
        assert_eq!(owner.info.role, TokenRole::Owner);
        let invite = create_member_invite(
            &conn,
            "vault-a",
            "Bob",
            Some(MIN_INVITE_TTL_MS),
            &owner.info.id,
        )
        .unwrap();
        assert!(invite.code.starts_with(MEMBER_INVITE_PREFIX));
        assert!(!format!("{invite:?}").contains(&*invite.code));

        let (vault, member) = redeem_member_invite(&mut conn, &invite.code, None).unwrap();
        assert_eq!(vault, "vault-a");
        assert_eq!(member.info.role, TokenRole::Member);
        assert_eq!(member.info.label, "Bob");
        assert!(db_token_allows(&conn, "vault-a", &token_digest(&member.token)).unwrap());
        assert!(!db_token_allows(&conn, "vault-b", &token_digest(&member.token)).unwrap());
        assert!(matches!(
            redeem_member_invite(&mut conn, &invite.code, None),
            Err(AdminError::Forbidden(_))
        ));

        let minted = mint_member_token(&conn, "vault-a", "Bob tablet").unwrap();
        assert_eq!(minted.info.role, TokenRole::Member);
        revoke_member_token(&conn, "vault-a", &minted.info.id).unwrap();
        assert!(!db_token_allows(&conn, "vault-a", &token_digest(&minted.token)).unwrap());
        // Owner tokens cannot be revoked through the member-only path.
        assert!(matches!(
            revoke_member_token(&conn, "vault-a", &owner.info.id),
            Err(AdminError::TokenNotFound(_))
        ));
        assert!(matches!(
            revoke_member_token(&conn, "vault-b", &member.info.id),
            Err(AdminError::TokenNotFound(_))
        ));
    }

    #[test]
    fn wipe_vault_tombstones_and_revoked_tokens_report_wiped() {
        let mut conn = open_memory_db().unwrap();
        let owner = create_token(&conn, "vault-a", "Owner").unwrap();
        let member = mint_member_token(&conn, "vault-a", "Bob").unwrap();
        conn.execute(
            "INSERT INTO envelopes (vault_id, record_id, device_id, updated_at, deleted, ciphertext, received_at)
             VALUES ('vault-a','r1','d',1,0,x'0102',1000)",
            [],
        )
        .unwrap();
        let wiped = wipe_vault(&mut conn, "vault-a").unwrap();
        assert_eq!(wiped.vault_id, "vault-a");
        assert!(wiped.wiped_at > 0);
        assert_eq!(wiped.envelopes, 1);
        assert_eq!(wiped.tokens, 2);
        assert_eq!(
            db_token_status(&conn, "vault-a", &token_digest(&owner.token)).unwrap(),
            VaultAccess::VaultWiped {
                wiped_at: wiped.wiped_at
            }
        );
        assert_eq!(
            db_token_status(&conn, "vault-a", &token_digest(&member.token)).unwrap(),
            VaultAccess::VaultWiped {
                wiped_at: wiped.wiped_at
            }
        );
        assert_eq!(
            db_token_status(&conn, "vault-b", &token_digest(&owner.token)).unwrap(),
            VaultAccess::Unknown
        );
        assert!(matches!(
            create_token(&conn, "vault-a", "again"),
            Err(AdminError::VaultWiped(_))
        ));
        let again = wipe_vault(&mut conn, "vault-a").unwrap();
        assert_eq!(again.wiped_at, wiped.wiped_at);
    }
}
