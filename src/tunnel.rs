//! Optional OpenTunnel reverse tunnel.
//!
//! Off by default. When enabled, the server keeps a blind TLS tunnel to a
//! relay so apps can reach it without port-forwarding. The certificate
//! private key stays on this machine. Tunnelled requests arrive on a
//! dedicated loopback listener that requires PROXY protocol; the main
//! `--bind` listener is unchanged so local health checks keep working.

use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::proxy_protocol::{read_proxy_header, unknown_visitor, PrefixedStream};

/// Default public OpenTunnel API.
pub const DEFAULT_API: &str = "https://opentunnel.xyz";
/// Profile name used in the on-disk identity layout.
pub const PROFILE: &str = "rvault-sync";
/// Random route names are 16 lowercase hex characters.
const RANDOM_ROUTE_LEN: usize = 16;
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Live tunnel status shared with `/health`.
#[derive(Debug, Default)]
pub struct TunnelRuntime {
    url: Mutex<Option<String>>,
    connected: AtomicBool,
}

impl TunnelRuntime {
    pub fn set_url(&self, url: Option<String>) {
        if let Ok(mut slot) = self.url.lock() {
            *slot = url;
        }
    }

    pub fn set_connected(&self, connected: bool) {
        self.connected.store(connected, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (Option<String>, bool) {
        let url = self.url.lock().ok().and_then(|g| g.clone());
        (url, self.connected.load(Ordering::Relaxed))
    }
}

/// Operator-facing tunnel settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub enabled: bool,
    pub api: String,
    /// `None` means a persisted random name (generated on first start).
    pub route: Option<String>,
    pub identity_dir: PathBuf,
}

impl TunnelConfig {
    /// Directory that holds the tunnel identity: next to the database.
    pub fn default_identity_dir(db: &Path) -> PathBuf {
        data_dir_for_db(db).join("opentunnel")
    }
}

/// Parent directory of the database file, or `.` when the path has none.
pub fn data_dir_for_db(db: &Path) -> PathBuf {
    db.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// Parse a truthy/falsey setting (`1`, `true`, `yes`, `on`, and the opposites).
pub fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        other => Err(format!(
            "invalid boolean {other:?} (use true/false, 1/0, yes/no, on/off)"
        )),
    }
}

/// Validate a route name: `@` or one DNS label of `[a-z0-9-]`.
pub fn validate_route_name(name: &str) -> Result<(), String> {
    if name == "@" {
        return Ok(());
    }
    let bytes = name.as_bytes();
    let ok_char = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let valid = match bytes {
        [] => false,
        [only] => ok_char(*only),
        [first, middle @ .., last] => {
            bytes.len() <= 63
                && ok_char(*first)
                && ok_char(*last)
                && middle.iter().all(|b| ok_char(*b) || *b == b'-')
        }
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid tunnel route name {name:?}: use @ or a lowercase DNS label"
        ))
    }
}

/// Public `https://` URL for a tunnel hostname and route.
pub fn public_url(hostname: &str, route: &str) -> String {
    if route == "@" {
        format!("https://{hostname}")
    } else {
        format!("https://{route}.{hostname}")
    }
}

/// 16-character lowercase hex route name from the OS CSPRNG.
pub fn random_route_name() -> String {
    let mut bytes = [0u8; RANDOM_ROUTE_LEN / 2];
    rand::fill(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Load a persisted route name, or create and store one.
///
/// A configured fixed name always wins and is written back so later starts
/// without the flag keep the same URL.
pub fn resolve_route_name(dir: &Path, configured: Option<&str>) -> Result<String, String> {
    ensure_private_dir(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join("route");
    if let Some(name) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        validate_route_name(name)?;
        write_secret(&path, format!("{name}\n").as_bytes())
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        return Ok(name.to_string());
    }
    if let Ok(existing) = fs::read_to_string(&path) {
        let name = existing.trim();
        if !name.is_empty() {
            validate_route_name(name)?;
            return Ok(name.to_string());
        }
    }
    let name = random_route_name();
    write_secret(&path, format!("{name}\n").as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(name)
}

/// Persist the public URL (no secrets) for `tunnel status`.
pub fn write_public_url(dir: &Path, url: &str) -> io::Result<()> {
    ensure_private_dir(dir)?;
    write_secret(&dir.join("public-url"), format!("{url}\n").as_bytes())
}

/// Public identity fields safe to show an operator. Never includes the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    pub hostname: String,
    pub route: String,
    pub url: String,
}

/// Read hostname + route from disk without loading the private key.
pub fn load_public_identity(dir: &Path) -> Result<Option<PublicIdentity>, String> {
    let route_path = dir.join("route");
    let tunnel_json = dir.join(PROFILE).join("tunnel.json");
    let url_path = dir.join("public-url");
    if !tunnel_json.is_file() && !url_path.is_file() {
        return Ok(None);
    }
    let route = fs::read_to_string(&route_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let hostname = if tunnel_json.is_file() {
        let raw = fs::read_to_string(&tunnel_json)
            .map_err(|e| format!("cannot read {}: {e}", tunnel_json.display()))?;
        let value: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("damaged tunnel.json: {e}"))?;
        value
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };
    let stored_url = fs::read_to_string(&url_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let url = match (stored_url, hostname.is_empty(), route.is_empty()) {
        (Some(url), _, _) => url,
        (None, false, false) => public_url(&hostname, &route),
        _ => {
            return Err(format!(
                "incomplete tunnel identity in {} (need hostname and route)",
                dir.display()
            ))
        }
    };
    Ok(Some(PublicIdentity {
        hostname,
        route,
        url,
    }))
}

/// Create `dir` as `0700` on Unix.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_secret(path: &Path, content: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Tighten identity files OpenTunnel wrote, in case umask differed.
pub fn tighten_identity_permissions(dir: &Path) -> io::Result<()> {
    ensure_private_dir(dir)?;
    let profile = dir.join(PROFILE);
    if profile.is_dir() {
        ensure_private_dir(&profile)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in [
                "token",
                "private-key.pem",
                "certificate.pem",
                "chain.pem",
                "tunnel.json",
                "pending.json",
            ] {
                let path = profile.join(name);
                if path.is_file() {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
                }
            }
        }
    }
    Ok(())
}

/// Validate the relay API URL.
pub fn parse_api_url(raw: &str) -> Result<String, String> {
    let url = raw.trim().trim_end_matches('/');
    if url.is_empty() {
        return Err("tunnel API URL is empty".into());
    }
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(format!(
            "tunnel API URL {url:?} must start with https:// or http://"
        ));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("tunnel API URL contains whitespace".into());
    }
    Ok(url.to_string())
}

/// Resolve the relay URL: explicit flag/env, else `OPENTUNNEL_API`, else default.
pub fn resolve_api_url(configured: Option<&str>) -> Result<String, String> {
    if let Some(url) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return parse_api_url(url);
    }
    if let Ok(url) = std::env::var("OPENTUNNEL_API") {
        if !url.trim().is_empty() {
            return parse_api_url(&url);
        }
    }
    Ok(DEFAULT_API.to_string())
}

/// Accept loop helper: require PROXY, only from loopback, never treat the
/// TCP peer as the visitor.
pub async fn accept_proxied(
    listener: &tokio::net::TcpListener,
) -> io::Result<(PrefixedStream, SocketAddr)> {
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            tracing::warn!(%peer, "rejecting non-loopback connection on the tunnel listener");
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(5), read_proxy_header(stream)).await {
            Ok(Ok((visitor, io))) => {
                let addr = visitor.unwrap_or_else(unknown_visitor);
                return Ok((io, addr));
            }
            Ok(Err(e)) => {
                tracing::debug!("dropping tunnel connection without a valid PROXY header: {e}");
            }
            Err(_) => {
                tracing::debug!("timed out waiting for PROXY header on the tunnel listener");
            }
        }
    }
}

/// Background task: provision, connect, retry with backoff, stop on shutdown.
#[cfg(unix)]
pub async fn run_tunnel(
    cfg: TunnelConfig,
    target: SocketAddr,
    runtime: Arc<TunnelRuntime>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut delay = BACKOFF_MIN;
    loop {
        if *shutdown.borrow() {
            runtime.set_connected(false);
            return;
        }
        match connect_once(&cfg, target, &runtime).await {
            Ok(mut tunnel) => {
                delay = BACKOFF_MIN;
                runtime.set_connected(true);
                tokio::select! {
                    result = tunnel.wait() => {
                        runtime.set_connected(false);
                        if let Err(e) = result {
                            tracing::warn!("tunnel stopped: {e}");
                        } else {
                            tracing::info!("tunnel stopped");
                        }
                    }
                    _ = shutdown.changed() => {
                        runtime.set_connected(false);
                        if let Err(e) = tunnel.close().await {
                            tracing::debug!("tunnel close: {e}");
                        }
                        tracing::info!("tunnel shut down");
                        return;
                    }
                }
            }
            Err(e) => {
                runtime.set_connected(false);
                tracing::warn!("tunnel unavailable ({e}); serving locally, retrying in {delay:?}");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = shutdown.changed() => {
                runtime.set_connected(false);
                return;
            }
        }
        delay = (delay * 2).min(BACKOFF_MAX);
    }
}

#[cfg(unix)]
async fn connect_once(
    cfg: &TunnelConfig,
    target: SocketAddr,
    runtime: &TunnelRuntime,
) -> Result<opentunnel::Tunnel, String> {
    ensure_private_dir(&cfg.identity_dir)
        .map_err(|e| format!("cannot create {}: {e}", cfg.identity_dir.display()))?;
    let route = resolve_route_name(&cfg.identity_dir, cfg.route.as_deref())?;
    let api = url::Url::parse(&cfg.api).map_err(|e| format!("bad tunnel API URL: {e}"))?;
    let client = opentunnel::Client::new(opentunnel::ClientOptions {
        api: Some(api),
        storage: Some(opentunnel::Storage::at(&cfg.identity_dir)),
        ca_cert: None,
    });
    let identity = client
        .ensure(PROFILE)
        .await
        .map_err(|e| format!("cannot provision tunnel: {e}"))?;
    tighten_identity_permissions(&cfg.identity_dir)
        .map_err(|e| format!("cannot tighten tunnel identity permissions: {e}"))?;
    let url = public_url(&identity.hostname, &route);
    write_public_url(&cfg.identity_dir, &url)
        .map_err(|e| format!("cannot write tunnel public URL: {e}"))?;
    runtime.set_url(Some(url.clone()));
    tracing::info!("tunnel public URL: {url}");
    tracing::info!(
        "tunnel route name is not authentication; vault tokens are still required on every request"
    );

    let routes = [(
        route,
        opentunnel::Route::new(target.to_string())
            .with_proxy_protocol(Some(opentunnel::ProxyProtocol::V2)),
    )]
    .into();
    let tunnel = client
        .connect(PROFILE, routes)
        .map_err(|e| format!("cannot start tunnel: {e}"))?;
    match tunnel.ready().await {
        Ok(()) => {
            tracing::info!("tunnel connected; {url} is reachable");
            Ok(tunnel)
        }
        Err(e) => Err(format!("tunnel did not become ready: {e}")),
    }
}

#[cfg(not(unix))]
pub async fn run_tunnel(
    _cfg: TunnelConfig,
    _target: SocketAddr,
    runtime: Arc<TunnelRuntime>,
    _shutdown: tokio::sync::watch::Receiver<bool>,
) {
    runtime.set_connected(false);
    tracing::error!("OpenTunnel reverse tunnelling is supported on Linux and macOS only");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bool_accepts_common_spellings() {
        assert!(parse_bool("true").unwrap());
        assert!(parse_bool("1").unwrap());
        assert!(parse_bool("YES").unwrap());
        assert!(!parse_bool("false").unwrap());
        assert!(!parse_bool("0").unwrap());
        assert!(!parse_bool("").unwrap());
        assert!(parse_bool("maybe").is_err());
    }

    #[test]
    fn route_names_are_dns_labels() {
        assert!(validate_route_name("@").is_ok());
        assert!(validate_route_name("a").is_ok());
        assert!(validate_route_name("sync").is_ok());
        assert!(validate_route_name("abcd1234efgh5678").is_ok());
        assert!(validate_route_name("").is_err());
        assert!(validate_route_name("API").is_err());
        assert!(validate_route_name("-bad").is_err());
        assert!(validate_route_name("bad-").is_err());
        assert!(validate_route_name("has.dot").is_err());
        assert!(validate_route_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn public_url_uses_route_or_apex() {
        assert_eq!(
            public_url("abcd.example.com", "sync"),
            "https://sync.abcd.example.com"
        );
        assert_eq!(
            public_url("abcd.example.com", "@"),
            "https://abcd.example.com"
        );
    }

    #[test]
    fn random_route_is_16_hex() {
        let a = random_route_name();
        let b = random_route_name();
        assert_eq!(a.len(), 16);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(a, b);
        validate_route_name(&a).unwrap();
    }

    #[test]
    fn route_name_persists_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let identity = dir.path().join("opentunnel");
        let first = resolve_route_name(&identity, None).unwrap();
        let second = resolve_route_name(&identity, None).unwrap();
        assert_eq!(first, second);
        let fixed = resolve_route_name(&identity, Some("sync")).unwrap();
        assert_eq!(fixed, "sync");
        let again = resolve_route_name(&identity, None).unwrap();
        assert_eq!(again, "sync");
    }

    #[cfg(unix)]
    #[test]
    fn identity_dir_and_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let identity = dir.path().join("opentunnel");
        resolve_route_name(&identity, Some("sync")).unwrap();
        write_public_url(&identity, "https://sync.abcd.example.com").unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&identity), 0o700);
        assert_eq!(mode(&identity.join("route")), 0o600);
        assert_eq!(mode(&identity.join("public-url")), 0o600);
    }

    #[test]
    fn public_identity_never_needs_the_private_key() {
        let dir = tempfile::tempdir().unwrap();
        let identity = dir.path().join("opentunnel");
        resolve_route_name(&identity, Some("sync")).unwrap();
        let profile = identity.join(PROFILE);
        ensure_private_dir(&profile).unwrap();
        write_secret(
            &profile.join("tunnel.json"),
            br#"{"id":"abcd","hostname":"abcd.example.com","certificateExpiry":"2099-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        write_secret(
            &profile.join("private-key.pem"),
            b"-----BEGIN PRIVATE KEY-----\nMUST-NOT-APPEAR\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        write_public_url(&identity, "https://sync.abcd.example.com").unwrap();
        let loaded = load_public_identity(&identity).unwrap().unwrap();
        assert_eq!(loaded.url, "https://sync.abcd.example.com");
        assert_eq!(loaded.route, "sync");
        let rendered = format!("{loaded:?}");
        assert!(!rendered.contains("MUST-NOT-APPEAR"));
        assert!(!rendered.contains("PRIVATE KEY"));
    }

    #[test]
    fn api_url_must_be_http_or_https() {
        assert_eq!(
            parse_api_url("https://tunnel.example.com/").unwrap(),
            "https://tunnel.example.com"
        );
        assert!(parse_api_url("ftp://tunnel.example.com").is_err());
        assert!(parse_api_url("").is_err());
    }

    #[test]
    fn data_dir_follows_the_database_path() {
        assert_eq!(
            TunnelConfig::default_identity_dir(Path::new("/var/lib/rvault-sync/sync.sqlite")),
            PathBuf::from("/var/lib/rvault-sync/opentunnel")
        );
        assert_eq!(
            TunnelConfig::default_identity_dir(Path::new("sync.sqlite")),
            PathBuf::from("./opentunnel")
        );
    }
}
