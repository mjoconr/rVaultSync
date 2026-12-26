//! rVaultSync: app-agnostic zero-knowledge sync server.
//!
//! One server for every vault-based app (rContact, rVaultWiki, …). It stores
//! opaque encrypted envelopes per vault and hands them back in order.
//! It never sees plaintext, master passwords or vault keys: compromise of the
//! server (or its disk) reveals nothing but ciphertext, record UUIDs,
//! timestamps and device ids.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::{
    extract::{DefaultBodyLimit, Path as UrlPath, Query, State},
    http::{header::HeaderName, HeaderMap, HeaderValue, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use futures_util::stream::{self, Stream};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub mod events;
pub mod invite;
pub mod protocol;
pub mod store;
use events::{EventHub, Subscription, VaultEvent};
use protocol::{
    CreateInviteRequest, CreateInviteResponse, CreateVaultRequest, CreateVaultResponse, Envelope,
    ErrorResponse, InviteMeta, ListInvitesResponse, ListTokensResponse, MintMemberRequest,
    MintMemberResponse, PullResponse, PushRequest, PushResponse, RedeemInviteRequest,
    RedeemInviteResponse, StoredEnvelope, TokenMeta,
};
pub use store::{valid_id, TokenRole};

/// Max JSON body for provisioning / membership endpoints (not vault push).
const ADMIN_BODY: usize = 16 * 1024;

/// Max (and default) envelopes returned per pull page. Clients may ask for
/// fewer with `&limit=` (clamped to `1..=PAGE_SIZE`).
pub const PAGE_SIZE: i64 = 500;
/// Default max size of one ciphertext (bytes, base64-decoded): 32 MiB, so
/// wiki attachments fit as well as small contact records.
pub const MAX_CIPHERTEXT: usize = 32 * 1024 * 1024;
/// Default max request body (whole push): 160 MiB. Large enough for the first
/// push of a big imported vault, small enough to bound memory per request.
pub const MAX_BODY: usize = 160 * 1024 * 1024;
/// Default max envelopes accepted in one push.
pub const MAX_ENVELOPES_PER_PUSH: usize = 50_000;

/// Per-request size ceilings (configurable with `--max-ciphertext-mib` /
/// `--max-body-mib`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Max decoded bytes of one envelope's ciphertext.
    pub max_ciphertext: usize,
    /// Max bytes of a whole request body.
    pub max_body: usize,
    /// Max envelopes in one push.
    pub max_envelopes_per_push: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_ciphertext: MAX_CIPHERTEXT,
            max_body: MAX_BODY,
            max_envelopes_per_push: MAX_ENVELOPES_PER_PUSH,
        }
    }
}

impl Limits {
    /// Limits from MiB values (as given on the command line / env).
    pub fn from_mib(max_ciphertext_mib: usize, max_body_mib: usize) -> Result<Self, String> {
        if max_ciphertext_mib == 0 || max_body_mib == 0 {
            return Err("size limits must be at least 1 MiB".into());
        }
        if max_ciphertext_mib > 4096 || max_body_mib > 4096 {
            return Err("size limits above 4096 MiB are not supported".into());
        }
        if max_body_mib < max_ciphertext_mib {
            return Err(format!(
                "max body ({max_body_mib} MiB) must be >= max ciphertext ({max_ciphertext_mib} MiB)"
            ));
        }
        Ok(Self {
            max_ciphertext: max_ciphertext_mib * 1024 * 1024,
            max_body: max_body_mib * 1024 * 1024,
            max_envelopes_per_push: MAX_ENVELOPES_PER_PUSH,
        })
    }
}

/// Access control. Tokens are stored as SHA-256 digests and compared in constant time.
#[derive(Clone, Default)]
pub struct AuthConfig {
    per_vault: HashMap<String, [u8; 32]>,
    global: Option<[u8; 32]>,
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field("vaults", &self.per_vault.keys().collect::<Vec<_>>())
            .field("global", &self.global.is_some())
            .finish()
    }
}

fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

impl AuthConfig {
    /// A token valid for every vault on this server.
    pub fn with_global_token(mut self, token: &str) -> Self {
        self.global = Some(digest(token));
        self
    }

    /// A token valid for one vault only.
    pub fn with_vault_token(mut self, vault_id: &str, token: &str) -> Self {
        self.per_vault.insert(vault_id.to_string(), digest(token));
        self
    }

    /// Parse `"vault_id=token,vault_id2=token2"`.
    pub fn parse_vault_tokens(mut self, spec: &str) -> Result<Self, String> {
        for pair in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (v, t) = pair
                .split_once('=')
                .ok_or_else(|| format!("bad token spec '{pair}' (want vault_id=token)"))?;
            if t.len() < 16 {
                return Err(format!("token for vault {v} is too short (min 16 chars)"));
            }
            self = self.with_vault_token(v.trim(), t.trim());
        }
        Ok(self)
    }

    pub fn is_empty(&self) -> bool {
        self.per_vault.is_empty() && self.global.is_none()
    }

    fn allows(&self, vault_id: &str, token: &str) -> bool {
        let d = digest(token);
        let vault_ok = self.per_vault.get(vault_id).is_some_and(|t| ct_eq(t, &d));
        let global_ok = self.global.as_ref().is_some_and(|t| ct_eq(t, &d));
        vault_ok || global_ok
    }

    /// True if `token` is a configured env/flag sync token (any vault or global).
    fn matches_any(&self, token: &str) -> bool {
        let d = digest(token);
        self.global.as_ref().is_some_and(|t| ct_eq(t, &d))
            || self.per_vault.values().any(|t| ct_eq(t, &d))
    }
}

pub struct AppState {
    db: Mutex<Connection>,
    auth: AuthConfig,
    limits: Limits,
    events: Arc<EventHub>,
}

pub type SharedState = Arc<AppState>;

/// Open (or create) the server database.
///
/// On Unix the file is created / tightened to `0600`: it only holds
/// ciphertext, but record ids, timestamps and device ids are still metadata.
pub fn open_db(path: &Path) -> rusqlite::Result<Connection> {
    restrict_db_file(path).map_err(|e| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some(format!("cannot prepare database file: {e}")),
        )
    })?;
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    init_db(&conn)?;
    Ok(conn)
}

/// Open an **existing** server database for administration (CLI / TUI).
///
/// Refuses to create a new file so a mistyped `--db` path can't silently
/// issue tokens into a database the running server never reads.
pub fn open_existing_db(path: &Path) -> Result<Connection, String> {
    if !path.is_file() {
        return Err(format!(
            "database {} not found — start the server once (it creates the file) or pass --db / RVAULT_SYNC_DB",
            path.display()
        ));
    }
    open_db(path).map_err(|e| format!("cannot open {}: {e}", path.display()))
}

fn restrict_db_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if !path.exists() {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub fn open_memory_db() -> rusqlite::Result<Connection> {
    let conn = Connection::open_in_memory()?;
    init_db(&conn)?;
    Ok(conn)
}

fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         CREATE TABLE IF NOT EXISTS envelopes (
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             vault_id TEXT NOT NULL,
             record_id TEXT NOT NULL,
             device_id TEXT NOT NULL,
             updated_at INTEGER NOT NULL,
             deleted INTEGER NOT NULL,
             ciphertext BLOB NOT NULL,
             received_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_env_vault_seq ON envelopes(vault_id, seq);
         CREATE INDEX IF NOT EXISTS idx_env_vault_record ON envelopes(vault_id, record_id, seq);",
    )?;
    store::migrate(conn)
}

/// Server state with the default [`Limits`].
pub fn state(conn: Connection, auth: AuthConfig) -> SharedState {
    state_with_limits(conn, auth, Limits::default())
}

/// Server state with custom size ceilings.
pub fn state_with_limits(conn: Connection, auth: AuthConfig, limits: Limits) -> SharedState {
    Arc::new(AppState {
        db: Mutex::new(conn),
        auth,
        limits,
        events: Arc::new(EventHub::default()),
    })
}

pub fn router(state: SharedState) -> Router {
    let max_body = state.limits.max_body;
    Router::new()
        .route("/health", get(health))
        .route("/v1/vaults/{vault_id}/push", post(push))
        .route("/v1/vaults/{vault_id}/pull", get(pull))
        .route("/v1/vaults/{vault_id}/events", get(events))
        .route(
            "/v1/vaults",
            post(create_vault).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/invites/redeem",
            post(redeem_invite).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/vaults/{vault_id}/tokens",
            get(list_vault_tokens)
                .post(mint_member_token)
                .layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/vaults/{vault_id}/tokens/{token_id}/revoke",
            post(revoke_member_token).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/vaults/{vault_id}/invites",
            get(list_vault_invites)
                .post(mint_member_invite)
                .layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/vaults/{vault_id}/invites/{invite_id}/revoke",
            post(revoke_member_invite).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

/// Serve on an already-bound listener (used by `main` and integration tests).
pub async fn serve(listener: tokio::net::TcpListener, state: SharedState) -> std::io::Result<()> {
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

struct ApiError(StatusCode, String, Option<i64>);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(ErrorResponse {
                error: self.1,
                latest_seq: self.2,
            }),
        )
            .into_response()
    }
}

fn internal<E: std::fmt::Display>(e: E) -> ApiError {
    tracing::error!("internal error: {e}");
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error".into(),
        None,
    )
}

fn bearer_token(headers: &HeaderMap) -> &str {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("")
}

fn unauthorized() -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, "unauthorized".into(), None)
}

fn forbidden() -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "forbidden".into(), None)
}

fn bad_request(msg: &str) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into(), None)
}

/// Accept the request if the Bearer token is (a) an active SQLite-backed token
/// issued for this exact vault, or (b) an env-configured
/// `RVAULT_SYNC_TOKENS` / `RVAULT_SYNC_TOKEN` token. DB tokens are read
/// live, so admin changes apply to the very next request.
async fn authorize(
    state: &SharedState,
    headers: &HeaderMap,
    vault_id: &str,
) -> Result<(), ApiError> {
    if !valid_id(vault_id) {
        return Err(bad_request("invalid vault id"));
    }
    let token = bearer_token(headers);
    if token.is_empty() {
        return Err(unauthorized());
    }
    if state.auth.allows(vault_id, token) {
        return Ok(());
    }
    let d = digest(token);
    let st = Arc::clone(state);
    let vault = vault_id.to_string();
    let ok = run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        store::db_token_allows(&conn, &vault, &d).map_err(internal)
    })
    .await?;
    if ok {
        Ok(())
    } else {
        Err(unauthorized())
    }
}

/// Owner-only vault administration. Member tokens for this vault get **403**.
/// Tokens for any other vault, creator tokens, and unknown tokens get **401**
/// so a caller cannot probe whether another vault id exists.
async fn authorize_owner(
    state: &SharedState,
    headers: &HeaderMap,
    vault_id: &str,
) -> Result<String, ApiError> {
    if !valid_id(vault_id) {
        return Err(bad_request("invalid vault id"));
    }
    let token = bearer_token(headers);
    if token.is_empty() {
        return Err(unauthorized());
    }
    let d = digest(token);
    let st = Arc::clone(state);
    let vault = vault_id.to_string();
    let auth = run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        store::db_token_auth(&conn, &vault, &d).map_err(internal)
    })
    .await?;
    if let Some(info) = auth {
        return if info.role == TokenRole::Owner {
            Ok(info.id)
        } else {
            Err(forbidden())
        };
    }
    if state.auth.allows(vault_id, token) {
        // Env/flag tokens can sync but cannot administer membership over HTTP.
        return Err(forbidden());
    }
    Err(unauthorized())
}

fn admin_error(e: store::AdminError) -> ApiError {
    match e {
        store::AdminError::InvalidVaultId(_) => bad_request("invalid vault id"),
        store::AdminError::InvalidMeta(_) | store::AdminError::InvalidRole(_) => {
            bad_request("invalid request")
        }
        store::AdminError::VaultExists(_) => {
            ApiError(StatusCode::CONFLICT, "vault already exists".into(), None)
        }
        store::AdminError::QuotaExceeded(_) | store::AdminError::LimitReached(_) => {
            ApiError(StatusCode::FORBIDDEN, "forbidden".into(), None)
        }
        store::AdminError::Forbidden(_) => unauthorized(),
        store::AdminError::TokenNotFound(_)
        | store::AdminError::InviteNotFound(_)
        | store::AdminError::VaultNotFound(_)
        | store::AdminError::CreatorTokenNotFound(_) => {
            ApiError(StatusCode::NOT_FOUND, "not found".into(), None)
        }
        store::AdminError::TokenAlreadyRevoked(_)
        | store::AdminError::InviteAlreadyClosed(_)
        | store::AdminError::CreatorTokenAlreadyRevoked(_) => {
            ApiError(StatusCode::CONFLICT, "already closed".into(), None)
        }
        store::AdminError::Db(e) => internal(e),
    }
}

fn latest_seq(conn: &Connection, vault_id: &str) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM envelopes WHERE vault_id = ?1",
        params![vault_id],
        |r| r.get(0),
    )
}

async fn health() -> impl IntoResponse {
    Json(
        serde_json::json!({"status": "ok", "service": "rvault-sync-server", "version": env!("CARGO_PKG_VERSION")}),
    )
}

#[derive(Deserialize)]
struct PullQuery {
    #[serde(default)]
    since: i64,
    /// Optional page size (additive; older clients never send it).
    #[serde(default)]
    limit: Option<i64>,
}

/// Page size for a pull: `limit` clamped to `1..=PAGE_SIZE`, default `PAGE_SIZE`.
fn page_len(limit: Option<i64>) -> i64 {
    limit.map_or(PAGE_SIZE, |l| l.clamp(1, PAGE_SIZE))
}

/// Run blocking SQLite work off the async executor so one slow query never
/// stalls every other connection's I/O.
async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(internal)?
}

async fn pull(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    Query(q): Query<PullQuery>,
    headers: HeaderMap,
) -> Result<Json<PullResponse>, ApiError> {
    authorize(&state, &headers, &vault_id).await?;
    let since = q.since.max(0);
    let limit = page_len(q.limit);
    run_blocking(move || pull_db(&state, &vault_id, since, limit))
        .await
        .map(Json)
}

fn pull_db(
    state: &AppState,
    vault_id: &str,
    since: i64,
    limit: i64,
) -> Result<PullResponse, ApiError> {
    let conn = state.db.lock().map_err(internal)?;
    let mut stmt = conn
        .prepare(
            "SELECT seq, record_id, device_id, updated_at, deleted, ciphertext FROM envelopes
             WHERE vault_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
        )
        .map_err(internal)?;
    let mut envelopes: Vec<StoredEnvelope> = stmt
        .query_map(params![vault_id, since, limit + 1], |r| {
            let ct: Vec<u8> = r.get(5)?;
            Ok(StoredEnvelope {
                seq: r.get(0)?,
                envelope: Envelope {
                    record_id: r.get(1)?,
                    device_id: r.get(2)?,
                    updated_at: r.get(3)?,
                    deleted: r.get::<_, i64>(4)? != 0,
                    ciphertext: base64::engine::general_purpose::STANDARD.encode(ct),
                },
            })
        })
        .map_err(internal)?
        .collect::<Result<_, _>>()
        .map_err(internal)?;
    let page = usize::try_from(limit).unwrap_or(1);
    let has_more = envelopes.len() > page;
    envelopes.truncate(page);
    drop(stmt);
    let latest = latest_seq(&conn, vault_id).map_err(internal)?;
    Ok(PullResponse {
        envelopes,
        latest_seq: latest,
        has_more,
    })
}

/// `GET /v1/vaults/{vault_id}/events`: a Server-Sent Events stream that tells
/// a client when its vault changed. Strictly zero-knowledge: events carry only
/// the vault's newest `seq` (and how many envelopes a push added).
///
/// * `event: ready` right after connecting, with the current `seq`, so a
///   reconnecting client can tell at once whether it missed anything.
/// * `event: update` whenever a push commits, with the new `seq` and `count`.
///   If a listener falls too far behind it gets one catch-up `update` with
///   the latest `seq` (and `count` 0) instead.
async fn events(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    authorize(&state, &headers, &vault_id).await?;
    // Subscribe before reading `seq` so no push can slip between the two.
    let sub = state.events.subscribe(&vault_id);
    let seq = {
        let st = Arc::clone(&state);
        let vault = vault_id.clone();
        run_blocking(move || {
            let conn = st.db.lock().map_err(internal)?;
            latest_seq(&conn, &vault).map_err(internal)
        })
        .await?
    };
    let mut resp = Sse::new(event_stream(state, vault_id, sub, seq))
        .keep_alive(
            KeepAlive::new()
                .interval(std::time::Duration::from_secs(25))
                .text("keepalive"),
        )
        .into_response();
    // Tell Caddy / nginx to flush every event instead of buffering.
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    Ok(resp)
}

enum Phase {
    Ready(i64),
    Live,
}

fn sse_event(name: &str, seq: i64, count: Option<usize>) -> Event {
    let data = match count {
        Some(count) => serde_json::json!({"seq": seq, "count": count}),
        None => serde_json::json!({"seq": seq}),
    };
    Event::default().event(name).data(data.to_string())
}

fn event_stream(
    state: SharedState,
    vault_id: String,
    sub: Subscription,
    seq: i64,
) -> impl Stream<Item = Result<Event, std::convert::Infallible>> {
    stream::unfold(
        (Phase::Ready(seq), sub, state, vault_id),
        |(phase, mut sub, state, vault_id)| async move {
            let ev = match phase {
                Phase::Ready(seq) => sse_event("ready", seq, None),
                Phase::Live => match sub.recv().await {
                    Ok(VaultEvent { seq, count }) => sse_event("update", seq, Some(count)),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Missed some events: resync the client to the latest seq.
                        let st = Arc::clone(&state);
                        let vault = vault_id.clone();
                        let seq = run_blocking(move || {
                            let conn = st.db.lock().map_err(internal)?;
                            latest_seq(&conn, &vault).map_err(internal)
                        })
                        .await
                        .ok()?;
                        sse_event("update", seq, Some(0))
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                },
            };
            Some((Ok(ev), (Phase::Live, sub, state, vault_id)))
        },
    )
}

async fn push(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
    Json(req): Json<PushRequest>,
) -> Result<Json<PushResponse>, ApiError> {
    authorize(&state, &headers, &vault_id).await?;
    if req.envelopes.len() > state.limits.max_envelopes_per_push {
        return Err(ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too many records in one push".into(),
            None,
        ));
    }
    // Validate first (outside the lock).
    let mut decoded = Vec::with_capacity(req.envelopes.len());
    for e in &req.envelopes {
        if !valid_id(&e.record_id) || !valid_id(&e.device_id) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "invalid record or device id".into(),
                None,
            ));
        }
        let ct = base64::engine::general_purpose::STANDARD
            .decode(&e.ciphertext)
            .map_err(|_| {
                ApiError(
                    StatusCode::BAD_REQUEST,
                    "ciphertext must be base64".into(),
                    None,
                )
            })?;
        if ct.len() > state.limits.max_ciphertext {
            return Err(ApiError(
                StatusCode::PAYLOAD_TOO_LARGE,
                "record too large".into(),
                None,
            ));
        }
        decoded.push(ct);
    }
    run_blocking(move || push_db(&state, &vault_id, &req, decoded))
        .await
        .map(Json)
}

fn push_db(
    state: &AppState,
    vault_id: &str,
    req: &PushRequest,
    decoded: Vec<Vec<u8>>,
) -> Result<PushResponse, ApiError> {
    let mut conn = state.db.lock().map_err(internal)?;
    let tx = conn.transaction().map_err(internal)?;
    // Optimistic concurrency: reject if any record changed since the client's view.
    for e in &req.envelopes {
        let newer: Option<i64> = tx
            .query_row(
                "SELECT seq FROM envelopes WHERE vault_id = ?1 AND record_id = ?2 AND seq > ?3 LIMIT 1",
                params![vault_id, e.record_id, req.base_seq],
                |r| r.get(0),
            )
            .optional()
            .map_err(internal)?;
        if newer.is_some() {
            let latest = latest_seq(&tx, vault_id).map_err(internal)?;
            return Err(ApiError(
                StatusCode::CONFLICT,
                "record changed on server; pull and retry".into(),
                Some(latest),
            ));
        }
    }
    let now = store::now_ms();
    for (e, ct) in req.envelopes.iter().zip(decoded) {
        tx.execute(
            "INSERT INTO envelopes (vault_id, record_id, device_id, updated_at, deleted, ciphertext, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![vault_id, e.record_id, e.device_id, e.updated_at, i64::from(e.deleted), ct, now],
        )
        .map_err(internal)?;
        let seq = tx.last_insert_rowid();
        // Compaction: only the newest version of each record is needed.
        tx.execute(
            "DELETE FROM envelopes WHERE vault_id = ?1 AND record_id = ?2 AND seq < ?3",
            params![vault_id, e.record_id, seq],
        )
        .map_err(internal)?;
    }
    let latest = latest_seq(&tx, vault_id).map_err(internal)?;
    tx.commit().map_err(internal)?;
    tracing::info!(vault = %vault_id, count = req.envelopes.len(), latest, "push accepted");
    if !req.envelopes.is_empty() {
        // Wake live listeners (seq + count only, never record data).
        state.events.publish(
            vault_id,
            VaultEvent {
                seq: latest,
                count: req.envelopes.len(),
            },
        );
    }
    Ok(PushResponse {
        accepted: req.envelopes.len(),
        latest_seq: latest,
    })
}

fn opt_label(label: Option<&str>) -> &str {
    label.unwrap_or("")
}

/// `POST /v1/vaults` — creator token provisions a vault and receives an owner token.
async fn create_vault(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: Option<Json<CreateVaultRequest>>,
) -> Result<(StatusCode, Json<CreateVaultResponse>), ApiError> {
    let token = bearer_token(&headers);
    if token.is_empty() {
        return Err(unauthorized());
    }
    let req = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(id) = req.vault_id.as_deref() {
        if !id.trim().is_empty() && !valid_id(id.trim()) {
            return Err(bad_request("invalid vault id"));
        }
    }
    let d = digest(token);
    let presented = token.to_string();
    let st = Arc::clone(&state);
    let created = run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        if let Some(creator) = store::creator_token_auth(&conn, &d).map_err(internal)? {
            let (vault_id, owner) = store::provision_vault(
                &mut conn,
                &creator.id,
                req.vault_id.as_deref(),
                opt_label(req.label.as_deref()),
            )
            .map_err(admin_error)?;
            return Ok(CreateVaultResponse {
                vault_id,
                token: owner.token.to_string(),
                token_id: owner.info.id,
                role: owner.info.role.as_str().to_string(),
                label: owner.info.label,
            });
        }
        let vault_tok = store::any_vault_token_matches(&conn, &d).map_err(internal)?;
        drop(conn);
        if vault_tok || st.auth.matches_any(&presented) {
            Err(forbidden())
        } else {
            Err(unauthorized())
        }
    })
    .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

/// `POST /v1/invites/redeem` — one-time member invite → member sync token.
async fn redeem_invite(
    State(state): State<SharedState>,
    Json(req): Json<RedeemInviteRequest>,
) -> Result<Json<RedeemInviteResponse>, ApiError> {
    if req.code.trim().is_empty() {
        return Err(unauthorized());
    }
    let st = Arc::clone(&state);
    run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        let (vault_id, member) =
            store::redeem_member_invite(&mut conn, &req.code, req.label.as_deref())
                .map_err(admin_error)?;
        Ok(Json(RedeemInviteResponse {
            vault_id,
            token: member.token.to_string(),
            token_id: member.info.id,
            role: member.info.role.as_str().to_string(),
            label: member.info.label,
        }))
    })
    .await
}

async fn list_vault_tokens(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Json<ListTokensResponse>, ApiError> {
    authorize_owner(&state, &headers, &vault_id).await?;
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        let tokens = store::list_tokens(&conn, Some(&vault_id))
            .map_err(admin_error)?
            .into_iter()
            .map(|t| TokenMeta {
                id: t.id,
                label: t.label,
                role: t.role.as_str().to_string(),
                created_at: t.created_at,
                last_used_at: t.last_used_at,
                revoked_at: t.revoked_at,
            })
            .collect();
        Ok(Json(ListTokensResponse { tokens }))
    })
    .await
}

async fn mint_member_token(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
    body: Option<Json<MintMemberRequest>>,
) -> Result<(StatusCode, Json<MintMemberResponse>), ApiError> {
    authorize_owner(&state, &headers, &vault_id).await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        let new = store::mint_member_token(&conn, &vault_id, opt_label(req.label.as_deref()))
            .map_err(admin_error)?;
        Ok((
            StatusCode::CREATED,
            Json(MintMemberResponse {
                vault_id,
                token: new.token.to_string(),
                token_id: new.info.id,
                role: new.info.role.as_str().to_string(),
                label: new.info.label,
            }),
        ))
    })
    .await
}

async fn revoke_member_token(
    State(state): State<SharedState>,
    UrlPath((vault_id, token_id)): UrlPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<TokenMeta>, ApiError> {
    authorize_owner(&state, &headers, &vault_id).await?;
    if !valid_id(&token_id) {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into(), None));
    }
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        let t = store::revoke_member_token(&conn, &vault_id, &token_id).map_err(admin_error)?;
        Ok(Json(TokenMeta {
            id: t.id,
            label: t.label,
            role: t.role.as_str().to_string(),
            created_at: t.created_at,
            last_used_at: t.last_used_at,
            revoked_at: t.revoked_at,
        }))
    })
    .await
}

async fn mint_member_invite(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
    body: Option<Json<CreateInviteRequest>>,
) -> Result<(StatusCode, Json<CreateInviteResponse>), ApiError> {
    let owner_id = authorize_owner(&state, &headers, &vault_id).await?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let ttl_ms = match req.expires_in_secs {
        Some(secs) if secs > 0 => Some(secs.saturating_mul(1000)),
        Some(_) => return Err(bad_request("invalid request")),
        None => None,
    };
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        let invite = store::create_member_invite(
            &conn,
            &vault_id,
            opt_label(req.label.as_deref()),
            ttl_ms,
            &owner_id,
        )
        .map_err(admin_error)?;
        Ok((
            StatusCode::CREATED,
            Json(CreateInviteResponse {
                invite_id: invite.info.id,
                vault_id: invite.info.vault_id,
                code: invite.code.to_string(),
                expires_at: invite.info.expires_at,
                label: invite.info.label,
            }),
        ))
    })
    .await
}

async fn list_vault_invites(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Json<ListInvitesResponse>, ApiError> {
    authorize_owner(&state, &headers, &vault_id).await?;
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        let invites = store::list_member_invites(&conn, &vault_id)
            .map_err(admin_error)?
            .into_iter()
            .map(|i| InviteMeta {
                id: i.id,
                label: i.label,
                created_at: i.created_at,
                expires_at: i.expires_at,
                redeemed_at: i.redeemed_at,
                revoked_at: i.revoked_at,
            })
            .collect();
        Ok(Json(ListInvitesResponse { invites }))
    })
    .await
}

async fn revoke_member_invite(
    State(state): State<SharedState>,
    UrlPath((vault_id, invite_id)): UrlPath<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<InviteMeta>, ApiError> {
    authorize_owner(&state, &headers, &vault_id).await?;
    if !valid_id(&invite_id) {
        return Err(ApiError(StatusCode::NOT_FOUND, "not found".into(), None));
    }
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        let i = store::revoke_member_invite(&conn, &vault_id, &invite_id).map_err(admin_error)?;
        Ok(Json(InviteMeta {
            id: i.id,
            label: i.label,
            created_at: i.created_at,
            expires_at: i.expires_at,
            redeemed_at: i.redeemed_at,
            revoked_at: i.revoked_at,
        }))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_check_uses_digests_and_constant_time_compare() {
        let a = digest("token-aaaaaaaaaaaaaaaa");
        let b = digest("token-aaaaaaaaaaaaaaab");
        assert!(ct_eq(&a, &a));
        assert!(!ct_eq(&a, &b));
        let auth = AuthConfig::default()
            .with_vault_token("v1", "v1-token-0123456789")
            .with_global_token("global-token-0123456789");
        assert!(auth.allows("v1", "v1-token-0123456789"));
        assert!(auth.allows("v2", "global-token-0123456789"));
        assert!(!auth.allows("v2", "v1-token-0123456789"));
        assert!(!auth.allows("v1", "v1-token-012345678"));
        assert!(!auth.allows("v1", ""));
    }

    #[test]
    fn init_db_uses_wal_with_full_synchronous() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("durable.sqlite")).unwrap();
        init_db(&conn).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        // 2 = FULL: fsync the WAL on every commit so an acknowledged write survives power loss.
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sync, 2);
    }

    #[test]
    fn existing_databases_gain_the_token_table() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        {
            // A v0.2.0-era database: envelopes only.
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE envelopes (seq INTEGER PRIMARY KEY AUTOINCREMENT, vault_id TEXT NOT NULL,
                 record_id TEXT NOT NULL, device_id TEXT NOT NULL, updated_at INTEGER NOT NULL,
                 deleted INTEGER NOT NULL, ciphertext BLOB NOT NULL, received_at INTEGER NOT NULL);
                 INSERT INTO envelopes VALUES (1,'v1','r1','d',1,0,x'00',5);",
            )
            .unwrap();
        }
        let conn = open_db(&path).unwrap();
        assert_eq!(store::list_vaults(&conn).unwrap().len(), 1);
        store::create_token(&conn, "v1", "").unwrap();
        drop(conn);
        let conn = open_db(&path).unwrap(); // idempotent
        assert_eq!(store::active_token_count(&conn).unwrap(), 1);
    }

    #[test]
    fn ids_are_restricted() {
        assert!(valid_id("3f2b6c1e-0000-4000-8000-000000000000"));
        assert!(valid_id("__keyring__"));
        for bad in ["", "..", "a/b", "a%2Fb", "a b", "ä", &"x".repeat(129)] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }
}
