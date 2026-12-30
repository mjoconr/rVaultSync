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
use std::time::Duration;

use crate::tunnel::TunnelRuntime;

use axum::{
    extract::{DefaultBodyLimit, Path as UrlPath, Query, State},
    http::{header::HeaderName, HeaderMap, HeaderValue, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Json, Router,
};
use base64::Engine;
use futures_util::stream::{self, Stream};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::watch;

pub mod bundle;
pub mod events;
pub mod invite;
pub mod protocol;
pub mod proxy_protocol;
pub mod settings;
pub mod store;
pub mod tunnel;
use events::{EventHub, LiveEvent, Subscription, VaultEvent};
use protocol::{
    BundleKdf, BundleMeta, BundleParamsRequest, BundleParamsResponse, ConfirmBundleRequest,
    CreateBundleRequest, CreateBundleResponse, CreateInviteRequest, CreateInviteResponse,
    CreateVaultRequest, CreateVaultResponse, Envelope, ErrorResponse, InviteMeta,
    ListBundlesResponse, ListInvitesResponse, ListTokensResponse, MintMemberRequest,
    MintMemberResponse, PullResponse, PushRequest, PushResponse, RedeemBundleRequest,
    RedeemBundleResponse, RedeemInviteRequest, RedeemInviteResponse, RevokeBundleRequest,
    StoredEnvelope, TokenMeta, UploadBundlePayloadRequest, VaultStatusResponse, WipeVaultResponse,
};
use store::VaultAccess;
pub use store::{valid_id, TokenRole};

/// How often a live SSE stream re-reads the database so a CLI `token revoke`
/// or `vault wipe` (which cannot reach this process's event hub) still
/// disconnects the affected client promptly.
const SSE_AUTH_RECHECK: std::time::Duration = std::time::Duration::from_secs(1);

/// After SIGTERM/SIGINT, live `/events` streams end at once and in-flight
/// requests have this long to finish. Remaining connections are then dropped
/// so systemd / launchd can restart the service without waiting out a long
/// stop timeout.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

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
    tunnel: Arc<TunnelRuntime>,
    shutdown: watch::Sender<bool>,
    hmac_key: zeroize::Zeroizing<[u8; 32]>,
    redeem_slots: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    /// Ask every live `/events` stream to end so graceful shutdown can finish.
    pub fn begin_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// True after [`Self::begin_shutdown`].
    pub fn is_shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    /// Watch that becomes `true` when the server starts shutting down.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }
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
    state_with_tunnel(conn, auth, limits, Arc::new(TunnelRuntime::default()))
}

/// Server state that also publishes optional reverse-tunnel status on `/health`.
pub fn state_with_tunnel(
    conn: Connection,
    auth: AuthConfig,
    limits: Limits,
    tunnel: Arc<TunnelRuntime>,
) -> SharedState {
    state_with_hmac_key(conn, auth, limits, tunnel, bundle::ephemeral_hmac_key())
}

/// Server state that uses a persisted HMAC key for invite-bundle params.
pub fn state_with_hmac_key(
    conn: Connection,
    auth: AuthConfig,
    limits: Limits,
    tunnel: Arc<TunnelRuntime>,
    hmac_key: zeroize::Zeroizing<[u8; 32]>,
) -> SharedState {
    let (shutdown, _) = watch::channel(false);
    Arc::new(AppState {
        db: Mutex::new(conn),
        auth,
        limits,
        events: Arc::new(EventHub::default()),
        tunnel,
        shutdown,
        hmac_key,
        redeem_slots: Arc::new(tokio::sync::Semaphore::new(bundle::MAX_CONCURRENT_REDEEMS)),
    })
}

/// Close the SQLite connection once every request handler has released it.
///
/// Dropping the last [`SharedState`] also closes the database; this waits
/// briefly for in-flight work, then closes explicitly so WAL files are
/// checkpointed before the process exits.
pub async fn close_shared_db(mut state: SharedState) {
    for _ in 0..50 {
        match Arc::try_unwrap(state) {
            Ok(app) => {
                let conn = app.db.into_inner().unwrap_or_else(|e| e.into_inner());
                if let Err((_, e)) = conn.close() {
                    tracing::warn!("closing database: {e}");
                }
                return;
            }
            Err(shared) => {
                state = shared;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    tracing::warn!("database still in use after shutdown; closing on drop");
    drop(state);
}

pub fn router(state: SharedState) -> Router {
    let max_body = state.limits.max_body;
    Router::new()
        .route("/health", get(health))
        .route("/v1/vaults/{vault_id}/push", post(push))
        .route("/v1/vaults/{vault_id}/pull", get(pull))
        .route("/v1/vaults/{vault_id}/events", get(events))
        .route("/v1/vaults/{vault_id}/status", get(vault_status))
        .route("/v1/vaults/{vault_id}", delete(wipe_vault_http))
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
        .route(
            "/v1/invite-bundles",
            get(list_invite_bundles)
                .post(create_invite_bundle)
                .layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/invite-bundles/payload",
            put(upload_invite_bundle_payload).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/invite-bundles/revoke",
            post(revoke_invite_bundle).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/invite-bundles/params",
            post(invite_bundle_params).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/invite-bundles/redeem",
            post(redeem_invite_bundle).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .route(
            "/v1/invite-bundles/confirm",
            post(confirm_invite_bundle).layer(DefaultBodyLimit::max(ADMIN_BODY)),
        )
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

/// Serve on an already-bound listener (used by `main` and integration tests).
pub async fn serve(listener: tokio::net::TcpListener, state: SharedState) -> std::io::Result<()> {
    serve_with_shutdown(listener, state, std::future::pending()).await
}

/// Serve until `shutdown` completes, then finish in-flight requests.
///
/// Live `/events` streams end as soon as shutdown starts. Remaining
/// connections have [`SHUTDOWN_DEADLINE`] to finish; after that they are
/// dropped so a stop cannot hang on a client that never disconnects.
pub async fn serve_with_shutdown(
    listener: tokio::net::TcpListener,
    state: SharedState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let notify = Arc::clone(&state);
    let router_state = Arc::clone(&state);
    let serve = async move {
        axum::serve(
            listener,
            router(router_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            shutdown.await;
            notify.begin_shutdown();
        })
        .await
    };
    finish_serve(state, serve).await
}

/// Serve the tunnel listener. Every connection must present a PROXY header
/// from a loopback peer (the embedded OpenTunnel client). The visitor address
/// from that header becomes `ConnectInfo`; it is never treated as proof that
/// the caller is local, and token auth still applies to every vault request.
pub async fn serve_proxy(
    listener: tokio::net::TcpListener,
    state: SharedState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    // ConnectInfo is omitted: handlers never trust the peer address, and a
    // custom PROXY listener cannot use axum's TcpListener ConnectInfo impl.
    let notify = Arc::clone(&state);
    let router_state = Arc::clone(&state);
    let serve = async move {
        axum::serve(ProxyListener::new(listener), router(router_state))
            .with_graceful_shutdown(async move {
                shutdown.await;
                notify.begin_shutdown();
            })
            .await
    };
    finish_serve(state, serve).await
}

/// Wait for `serve` to finish. Once shutdown has been requested, give
/// in-flight work [`SHUTDOWN_DEADLINE`] and then drop remaining connections.
async fn finish_serve<F>(state: SharedState, serve: F) -> std::io::Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    let mut rx = state.subscribe_shutdown();
    tokio::pin!(serve);
    if state.is_shutting_down() {
        return drain_or_drop(serve).await;
    }
    loop {
        tokio::select! {
            biased;
            result = &mut serve => return result,
            changed = rx.changed() => {
                if changed.is_err() || *rx.borrow() {
                    return drain_or_drop(serve).await;
                }
            }
        }
    }
}

async fn drain_or_drop<F>(serve: std::pin::Pin<&mut F>) -> std::io::Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    match tokio::time::timeout(SHUTDOWN_DEADLINE, serve).await {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!("shutdown deadline reached; dropping remaining connections");
            Ok(())
        }
    }
}

struct ProxyListener {
    inner: tokio::net::TcpListener,
}

impl ProxyListener {
    fn new(inner: tokio::net::TcpListener) -> Self {
        Self { inner }
    }
}

impl axum::serve::Listener for ProxyListener {
    type Io = crate::proxy_protocol::PrefixedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match tunnel::accept_proxied(&self.inner).await {
                Ok(pair) => return pair,
                Err(e) => {
                    tracing::error!("tunnel listener accept failed: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

struct ApiError {
    status: StatusCode,
    error: String,
    latest_seq: Option<i64>,
    message: Option<String>,
    vault_id: Option<String>,
    wiped_at: Option<i64>,
}

impl ApiError {
    fn new(status: StatusCode, error: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
            latest_seq: None,
            message: None,
            vault_id: None,
            wiped_at: None,
        }
    }

    fn conflict(latest_seq: i64) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            error: "record changed on server; pull and retry".into(),
            latest_seq: Some(latest_seq),
            message: None,
            vault_id: None,
            wiped_at: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorResponse {
                error: self.error,
                latest_seq: self.latest_seq,
                message: self.message,
                vault_id: self.vault_id,
                wiped_at: self.wiped_at,
            }),
        )
            .into_response()
    }
}

fn internal<E: std::fmt::Display>(e: E) -> ApiError {
    tracing::error!("internal error: {e}");
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn bearer_token(headers: &HeaderMap) -> &str {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or("")
}

fn unauthorized() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized")
}

fn forbidden() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "forbidden")
}

fn bad_request(msg: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, msg)
}

fn token_revoked() -> ApiError {
    let mut err = ApiError::new(StatusCode::FORBIDDEN, "token_revoked");
    err.message = Some("this vault sync token has been revoked".into());
    err
}

fn vault_wiped(vault_id: &str, wiped_at: i64) -> ApiError {
    let mut err = ApiError::new(StatusCode::GONE, "vault_wiped");
    err.vault_id = Some(vault_id.to_string());
    err.wiped_at = Some(wiped_at);
    err
}

/// Authenticated vault session after a successful token check.
#[derive(Clone)]
struct AuthSession {
    token_id: String,
    role: TokenRole,
    label: String,
}

/// Accept the request if the Bearer token is (a) an active SQLite-backed token
/// issued for this exact vault, or (b) an env-configured
/// `RVAULT_SYNC_TOKENS` / `RVAULT_SYNC_TOKEN` token. DB tokens are read
/// live, so admin changes apply to the very next request.
///
/// A revoked token for **this** vault returns **403** `token_revoked`. A
/// previously valid token for a wiped vault returns **410** `vault_wiped`.
/// Unknown tokens, and tokens that belong to a different vault, stay **401**.
async fn authorize(
    state: &SharedState,
    headers: &HeaderMap,
    vault_id: &str,
) -> Result<AuthSession, ApiError> {
    if !valid_id(vault_id) {
        return Err(bad_request("invalid vault id"));
    }
    let token = bearer_token(headers);
    if token.is_empty() {
        return Err(unauthorized());
    }
    let d = digest(token);
    let env_ok = state.auth.allows(vault_id, token);
    let st = Arc::clone(state);
    let vault = vault_id.to_string();
    let access = run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        if env_ok {
            if let Some(wiped_at) = store::vault_wiped_at(&conn, &vault).map_err(internal)? {
                return Ok(VaultAccess::VaultWiped { wiped_at });
            }
            return Ok(VaultAccess::Active(store::DbTokenAuth {
                id: String::new(),
                role: TokenRole::Owner,
                label: String::new(),
            }));
        }
        store::db_token_status(&conn, &vault, &d).map_err(internal)
    })
    .await?;
    match access {
        VaultAccess::Active(info) => Ok(AuthSession {
            token_id: info.id,
            role: info.role,
            label: info.label,
        }),
        VaultAccess::TokenRevoked => Err(token_revoked()),
        VaultAccess::VaultWiped { wiped_at } => Err(vault_wiped(vault_id, wiped_at)),
        VaultAccess::Unknown => Err(unauthorized()),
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
    let wiped = {
        let st = Arc::clone(state);
        let vault = vault_id.to_string();
        let digest = d;
        run_blocking(move || {
            let conn = st.db.lock().map_err(internal)?;
            match store::db_token_status(&conn, &vault, &digest).map_err(internal)? {
                VaultAccess::VaultWiped { wiped_at } => Ok(Some(wiped_at)),
                VaultAccess::TokenRevoked => Err(token_revoked()),
                _ => Ok(None),
            }
        })
        .await?
    };
    if let Some(wiped_at) = wiped {
        return Err(vault_wiped(vault_id, wiped_at));
    }
    if state.auth.allows(vault_id, token) {
        let wiped_at = {
            let st = Arc::clone(state);
            let vault = vault_id.to_string();
            run_blocking(move || {
                let conn = st.db.lock().map_err(internal)?;
                store::vault_wiped_at(&conn, &vault).map_err(internal)
            })
            .await?
        };
        if let Some(wiped_at) = wiped_at {
            return Err(vault_wiped(vault_id, wiped_at));
        }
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
            ApiError::new(StatusCode::CONFLICT, "vault already exists")
        }
        store::AdminError::QuotaExceeded(_) | store::AdminError::LimitReached(_) => {
            ApiError::new(StatusCode::FORBIDDEN, "forbidden")
        }
        store::AdminError::Forbidden(_) => unauthorized(),
        store::AdminError::TokenNotFound(_)
        | store::AdminError::InviteNotFound(_)
        | store::AdminError::VaultNotFound(_)
        | store::AdminError::CreatorTokenNotFound(_) => {
            ApiError::new(StatusCode::NOT_FOUND, "not found")
        }
        store::AdminError::TokenAlreadyRevoked(_)
        | store::AdminError::InviteAlreadyClosed(_)
        | store::AdminError::CreatorTokenAlreadyRevoked(_) => {
            ApiError::new(StatusCode::CONFLICT, "already closed")
        }
        store::AdminError::VaultWiped(v) => {
            // Looked up by the caller when a timestamp is required; this path
            // is for admin operations on a vault that can no longer change.
            vault_wiped(&v, 0)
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

async fn health(State(state): State<SharedState>) -> impl IntoResponse {
    let mut body = serde_json::json!({
        "status": "ok",
        "service": "rvault-sync-server",
        "version": env!("CARGO_PKG_VERSION"),
    });
    let (url, connected) = state.tunnel.snapshot();
    if let Some(url) = url {
        body["tunnel_url"] = serde_json::Value::String(url);
        body["tunnel_connected"] = serde_json::Value::Bool(connected);
    }
    Json(body)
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
    let session = authorize(&state, &headers, &vault_id).await?;
    let token = bearer_token(&headers).to_string();
    let digest = digest(&token);
    let env_ok = state.auth.allows(&vault_id, &token);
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
    let mut resp = Sse::new(event_stream(
        state,
        vault_id,
        sub,
        seq,
        session.token_id,
        digest,
        env_ok,
    ))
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
    Done,
}

fn sse_event(name: &str, seq: i64, count: Option<usize>) -> Event {
    let data = match count {
        Some(count) => serde_json::json!({"seq": seq, "count": count}),
        None => serde_json::json!({"seq": seq}),
    };
    Event::default().event(name).data(data.to_string())
}

fn sse_control(name: &str, vault_id: &str) -> Event {
    Event::default()
        .event(name)
        .data(serde_json::json!({"vault_id": vault_id, "reason": name}).to_string())
}

struct SseConn {
    phase: Phase,
    sub: Subscription,
    state: SharedState,
    vault_id: String,
    token_id: String,
    digest: [u8; 32],
    env_ok: bool,
    shutdown: watch::Receiver<bool>,
}

async fn sse_access(conn: &SseConn) -> Option<VaultAccess> {
    let st = Arc::clone(&conn.state);
    let vault = conn.vault_id.clone();
    let digest = conn.digest;
    let env_ok = conn.env_ok;
    run_blocking(move || {
        let db = st.db.lock().map_err(internal)?;
        if env_ok {
            if let Some(wiped_at) = store::vault_wiped_at(&db, &vault).map_err(internal)? {
                return Ok(VaultAccess::VaultWiped { wiped_at });
            }
            return Ok(VaultAccess::Active(store::DbTokenAuth {
                id: String::new(),
                role: TokenRole::Owner,
                label: String::new(),
            }));
        }
        store::db_token_status(&db, &vault, &digest).map_err(internal)
    })
    .await
    .ok()
}

fn event_stream(
    state: SharedState,
    vault_id: String,
    sub: Subscription,
    seq: i64,
    token_id: String,
    digest: [u8; 32],
    env_ok: bool,
) -> impl Stream<Item = Result<Event, std::convert::Infallible>> {
    let shutdown = state.subscribe_shutdown();
    stream::unfold(
        SseConn {
            phase: Phase::Ready(seq),
            sub,
            state,
            vault_id,
            token_id,
            digest,
            env_ok,
            shutdown,
        },
        |mut conn| async move {
            match conn.phase {
                Phase::Done => None,
                Phase::Ready(seq) => {
                    if conn.state.is_shutting_down() {
                        return None;
                    }
                    conn.phase = Phase::Live;
                    Some((Ok(sse_event("ready", seq, None)), conn))
                }
                Phase::Live => loop {
                    if *conn.shutdown.borrow() {
                        return None;
                    }
                    tokio::select! {
                        _ = conn.shutdown.changed() => {
                            if *conn.shutdown.borrow() {
                                return None;
                            }
                        }
                        ev = conn.sub.recv() => {
                            match ev {
                                Ok(LiveEvent::Update(VaultEvent { seq, count })) => {
                                    return Some((Ok(sse_event("update", seq, Some(count))), conn));
                                }
                                Ok(LiveEvent::TokenRevoked { token_id }) => {
                                    if !conn.token_id.is_empty() && token_id == conn.token_id {
                                        conn.phase = Phase::Done;
                                        return Some((
                                            Ok(sse_control("token_revoked", &conn.vault_id)),
                                            conn,
                                        ));
                                    }
                                }
                                Ok(LiveEvent::VaultWiped) => {
                                    conn.phase = Phase::Done;
                                    return Some((
                                        Ok(sse_control("vault_wiped", &conn.vault_id)),
                                        conn,
                                    ));
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                    match sse_access(&conn).await {
                                        Some(VaultAccess::TokenRevoked) => {
                                            conn.phase = Phase::Done;
                                            return Some((
                                                Ok(sse_control("token_revoked", &conn.vault_id)),
                                                conn,
                                            ));
                                        }
                                        Some(VaultAccess::VaultWiped { .. }) => {
                                            conn.phase = Phase::Done;
                                            return Some((
                                                Ok(sse_control("vault_wiped", &conn.vault_id)),
                                                conn,
                                            ));
                                        }
                                        _ => {
                                            let st = Arc::clone(&conn.state);
                                            let vault = conn.vault_id.clone();
                                            let seq = run_blocking(move || {
                                                let db = st.db.lock().map_err(internal)?;
                                                latest_seq(&db, &vault).map_err(internal)
                                            })
                                            .await
                                            .ok()?;
                                            return Some((
                                                Ok(sse_event("update", seq, Some(0))),
                                                conn,
                                            ));
                                        }
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                    return None;
                                }
                            }
                        }
                        _ = tokio::time::sleep(SSE_AUTH_RECHECK) => {
                            match sse_access(&conn).await {
                                Some(VaultAccess::TokenRevoked) => {
                                    conn.phase = Phase::Done;
                                    return Some((
                                        Ok(sse_control("token_revoked", &conn.vault_id)),
                                        conn,
                                    ));
                                }
                                Some(VaultAccess::VaultWiped { .. }) => {
                                    conn.phase = Phase::Done;
                                    return Some((
                                        Ok(sse_control("vault_wiped", &conn.vault_id)),
                                        conn,
                                    ));
                                }
                                Some(VaultAccess::Unknown) => return None,
                                _ => {}
                            }
                        }
                    }
                },
            }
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
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too many records in one push",
        ));
    }
    // Validate first (outside the lock).
    let mut decoded = Vec::with_capacity(req.envelopes.len());
    for e in &req.envelopes {
        if !valid_id(&e.record_id) || !valid_id(&e.device_id) {
            return Err(bad_request("invalid record or device id"));
        }
        let ct = base64::engine::general_purpose::STANDARD
            .decode(&e.ciphertext)
            .map_err(|_| bad_request("ciphertext must be base64"))?;
        if ct.len() > state.limits.max_ciphertext {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "record too large",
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
            return Err(ApiError::conflict(latest));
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

/// `GET /v1/vaults/{vault_id}/status` — role and wipe/revoke check-in.
async fn vault_status(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Json<VaultStatusResponse>, ApiError> {
    let session = authorize(&state, &headers, &vault_id).await?;
    Ok(Json(VaultStatusResponse {
        vault_id,
        status: "active".into(),
        role: session.role.as_str().to_string(),
        token_id: session.token_id,
        label: session.label,
    }))
}

/// `DELETE /v1/vaults/{vault_id}` — owner wipe: purge envelopes, revoke every
/// token and open invite, record a tombstone, and close live SSE streams.
async fn wipe_vault_http(
    State(state): State<SharedState>,
    UrlPath(vault_id): UrlPath<String>,
    headers: HeaderMap,
) -> Result<Json<WipeVaultResponse>, ApiError> {
    authorize_owner(&state, &headers, &vault_id).await?;
    let st = Arc::clone(&state);
    let wiped = run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        let info = store::wipe_vault(&mut conn, &vault_id).map_err(admin_error)?;
        drop(conn);
        st.events.publish_vault_wiped(&info.vault_id);
        Ok(WipeVaultResponse {
            vault_id: info.vault_id,
            status: "wiped".into(),
            wiped_at: info.wiped_at,
        })
    })
    .await?;
    Ok(Json(wiped))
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
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
    }
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        let t = store::revoke_member_token(&conn, &vault_id, &token_id).map_err(admin_error)?;
        drop(conn);
        st.events.publish_token_revoked(&vault_id, &t.id);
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

fn bundle_error(e: store::AdminError) -> ApiError {
    match e {
        store::AdminError::QuotaExceeded(_) => {
            ApiError::new(StatusCode::FORBIDDEN, "quota exceeded")
        }
        store::AdminError::LimitReached(m) => ApiError::new(StatusCode::FORBIDDEN, m),
        store::AdminError::InviteNotFound(_) | store::AdminError::CreatorTokenNotFound(_) => {
            ApiError::new(StatusCode::NOT_FOUND, "not found")
        }
        store::AdminError::InviteAlreadyClosed(_) => {
            ApiError::new(StatusCode::CONFLICT, "already closed")
        }
        store::AdminError::InvalidMeta(_) | store::AdminError::InvalidVaultId(_) => {
            bad_request("invalid request")
        }
        other => admin_error(other),
    }
}

fn bundle_meta(info: bundle::BundleInfo) -> BundleMeta {
    BundleMeta {
        id: info.id,
        app: info.app,
        label: info.label,
        state: info.state.as_str().to_string(),
        created_at: info.created_at,
        expires_at: info.expires_at,
        attempts: info.attempts,
        has_payload: info.has_payload,
        issued_at: info.issued_at,
        closed_at: info.closed_at,
        personal_vault_id: info.personal_vault_id,
    }
}

async fn authorize_creator(
    state: &SharedState,
    headers: &HeaderMap,
) -> Result<store::CreatorTokenInfo, ApiError> {
    let token = bearer_token(headers);
    if token.is_empty() {
        return Err(unauthorized());
    }
    let d = digest(token);
    let presented = token.to_string();
    let st = Arc::clone(state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        if let Some(creator) = store::creator_token_auth(&conn, &d).map_err(internal)? {
            return Ok(creator);
        }
        let vault_tok = store::any_vault_token_matches(&conn, &d).map_err(internal)?;
        drop(conn);
        if vault_tok || st.auth.matches_any(&presented) {
            Err(forbidden())
        } else {
            Err(unauthorized())
        }
    })
    .await
}

/// `POST /v1/invite-bundles` — creator token creates a bundle and reserves quota.
async fn create_invite_bundle(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<CreateBundleRequest>,
) -> Result<(StatusCode, Json<CreateBundleResponse>), ApiError> {
    let creator = authorize_creator(&state, &headers).await?;
    let invites: Vec<bundle::BundleInviteRef> = req
        .invites
        .into_iter()
        .map(|i| bundle::BundleInviteRef {
            vault_id: i.vault_id,
            invite_id: i.invite_id,
        })
        .collect();
    let st = Arc::clone(&state);
    let created = run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        bundle::create_bundle(
            &mut conn,
            &creator.id,
            req.app.as_deref().unwrap_or(""),
            req.label.as_deref().unwrap_or(""),
            req.expires_in_secs,
            &invites,
        )
        .map_err(bundle_error)
    })
    .await?;
    tracing::info!(
        bundle = %created.info.id,
        creator = %created.info.creator_id,
        "invite bundle created"
    );
    Ok((
        StatusCode::CREATED,
        Json(CreateBundleResponse {
            id: created.info.id,
            server_secret: created.server_secret.to_string(),
            expires_at: created.info.expires_at,
        }),
    ))
}

/// `PUT /v1/invite-bundles/payload` — upload ciphertext once.
async fn upload_invite_bundle_payload(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<UploadBundlePayloadRequest>,
) -> Result<Json<BundleMeta>, ApiError> {
    let creator = authorize_creator(&state, &headers).await?;
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(req.ciphertext.trim())
        .map_err(|_| bad_request("invalid request"))?;
    let salt = base64::engine::general_purpose::STANDARD
        .decode(req.salt.trim())
        .map_err(|_| bad_request("invalid request"))?;
    let BundleKdf { alg, m, t, p } = req.kdf;
    let st = Arc::clone(&state);
    let info = run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        let info = bundle::upload_payload(
            &mut conn,
            &creator.id,
            &req.id,
            bundle::PayloadUpload {
                ciphertext: &ciphertext,
                salt: &salt,
                kdf_alg: &alg,
                kdf_m: m,
                kdf_t: t,
                kdf_p: p,
                auth_hash: &req.auth_hash,
            },
        )
        .map_err(bundle_error)?;
        tracing::info!(bundle = %info.id, creator = %info.creator_id, "invite bundle payload stored");
        Ok(info)
    })
    .await?;
    Ok(Json(bundle_meta(info)))
}

/// `GET /v1/invite-bundles` — list the caller's bundles without secrets.
async fn list_invite_bundles(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<Json<ListBundlesResponse>, ApiError> {
    let creator = authorize_creator(&state, &headers).await?;
    let st = Arc::clone(&state);
    run_blocking(move || {
        let conn = st.db.lock().map_err(internal)?;
        bundle::expire_due_bundles(&conn).map_err(bundle_error)?;
        let bundles = bundle::list_bundles(&conn, &creator.id)
            .map_err(bundle_error)?
            .into_iter()
            .map(bundle_meta)
            .collect();
        Ok(Json(ListBundlesResponse { bundles }))
    })
    .await
}

/// `POST /v1/invite-bundles/revoke` — close a bundle owned by the caller.
async fn revoke_invite_bundle(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<RevokeBundleRequest>,
) -> Result<Json<BundleMeta>, ApiError> {
    let creator = authorize_creator(&state, &headers).await?;
    let st = Arc::clone(&state);
    run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        let info = bundle::revoke_bundle(&mut conn, &creator.id, &req.id).map_err(bundle_error)?;
        tracing::info!(bundle = %info.id, creator = %info.creator_id, "invite bundle revoked");
        Ok(Json(bundle_meta(info)))
    })
    .await
}

fn invalid_invite() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid invite")
}

/// `POST /v1/invite-bundles/params` — salt and KDF; fake values for unknown ids.
async fn invite_bundle_params(
    State(state): State<SharedState>,
    Json(req): Json<BundleParamsRequest>,
) -> Result<Json<BundleParamsResponse>, ApiError> {
    let st = Arc::clone(&state);
    run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        let params = bundle::bundle_params(&mut conn, &st.hmac_key, &req.id).map_err(internal)?;
        tracing::info!(bundle = %req.id, "invite bundle params");
        Ok(Json(BundleParamsResponse {
            salt: base64::engine::general_purpose::STANDARD.encode(&params.salt),
            kdf: BundleKdf {
                alg: "argon2id".into(),
                m: params.kdf_m,
                t: params.kdf_t,
                p: params.kdf_p,
            },
            expires_at: params.expires_at,
        }))
    })
    .await
}

/// `POST /v1/invite-bundles/redeem` — one-time proof, personal vault, payload.
async fn redeem_invite_bundle(
    State(state): State<SharedState>,
    Json(req): Json<RedeemBundleRequest>,
) -> Result<Json<RedeemBundleResponse>, ApiError> {
    let permit = Arc::clone(&state.redeem_slots)
        .try_acquire_owned()
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy"))?;
    let st = Arc::clone(&state);
    let auth_key = zeroize::Zeroizing::new(req.auth_key);
    let token_hash = req.token_hash;
    let retry_hash = zeroize::Zeroizing::new(req.retry_hash);
    let id = req.id;
    let result = run_blocking(move || {
        let _permit = permit;
        let mut conn = st.db.lock().map_err(internal)?;
        match bundle::redeem_bundle(&mut conn, &id, &auth_key, &token_hash, &retry_hash)
            .map_err(internal)?
        {
            bundle::RedeemOutcome::Ok {
                vault_id,
                ciphertext,
                server_secret,
                creator_id,
            } => {
                tracing::info!(bundle = %id, creator = %creator_id, "invite bundle redeemed");
                Ok(RedeemBundleResponse {
                    vault_id,
                    ciphertext: base64::engine::general_purpose::STANDARD.encode(ciphertext),
                    server_secret: server_secret.to_string(),
                })
            }
            bundle::RedeemOutcome::WrongPassword { tries_left } => {
                tracing::info!(bundle = %id, "invite bundle proof rejected");
                let mut err = ApiError::new(StatusCode::UNAUTHORIZED, "wrong password");
                err.message = Some(format!("{tries_left} tries left"));
                Err(err)
            }
            bundle::RedeemOutcome::Invalid => {
                tracing::info!(bundle = %id, "invite bundle redeem rejected");
                Err(invalid_invite())
            }
        }
    })
    .await?;
    Ok(Json(result))
}

/// `POST /v1/invite-bundles/confirm` — drop ciphertext after the member finishes.
async fn confirm_invite_bundle(
    State(state): State<SharedState>,
    Json(req): Json<ConfirmBundleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let st = Arc::clone(&state);
    let retry_hash = zeroize::Zeroizing::new(req.retry_hash);
    let id = req.id;
    run_blocking(move || {
        let mut conn = st.db.lock().map_err(internal)?;
        if bundle::confirm_bundle(&mut conn, &id, &retry_hash).map_err(internal)? {
            tracing::info!(bundle = %id, "invite bundle confirmed");
            Ok(Json(serde_json::json!({"status": "confirmed"})))
        } else {
            tracing::info!(bundle = %id, "invite bundle confirm rejected");
            Err(invalid_invite())
        }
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
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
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
