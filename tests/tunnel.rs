//! Trust-boundary and PROXY-protocol tests for the optional reverse tunnel.
//! These stay on loopback and never contact a public relay.

use std::time::Duration;

use rvault_sync_server::proxy_protocol::test_v2_tcp4;
use rvault_sync_server::tunnel::TunnelRuntime;
use rvault_sync_server::{
    open_memory_db, serve, serve_proxy, state_with_tunnel, AuthConfig, Limits,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const TOKEN: &str = "tunnel-token-0123456789ab";

async fn start_local() -> (String, std::sync::Arc<TunnelRuntime>) {
    let conn = open_memory_db().unwrap();
    let runtime = std::sync::Arc::new(TunnelRuntime::default());
    runtime.set_url(Some("https://sync.abcd.example.com".into()));
    runtime.set_connected(true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = state_with_tunnel(
        conn,
        AuthConfig::default().with_vault_token("v1", TOKEN),
        Limits::default(),
        runtime.clone(),
    );
    tokio::spawn(serve(listener, state));
    (format!("http://{addr}"), runtime)
}

async fn start_proxy() -> std::net::SocketAddr {
    let conn = open_memory_db().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = state_with_tunnel(
        conn,
        AuthConfig::default().with_vault_token("v1", TOKEN),
        Limits::default(),
        std::sync::Arc::new(TunnelRuntime::default()),
    );
    tokio::spawn(serve_proxy(listener, state, std::future::pending()));
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_is_not_trusted_without_a_token() {
    let (url, _) = start_local().await;
    let http = reqwest::Client::new();
    let r = http
        .get(format!("{url}/v1/vaults/v1/pull?since=0"))
        .header("X-Forwarded-For", "127.0.0.1")
        .header("Host", "localhost")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    let r = http
        .get(format!("{url}/v1/vaults/v1/pull?since=0"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_exposes_the_public_tunnel_url() {
    let (url, _) = start_local().await;
    let v: serde_json::Value = reqwest::get(format!("{url}/health"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["tunnel_url"], "https://sync.abcd.example.com");
    assert_eq!(v["tunnel_connected"], true);
}

async fn proxy_http(addr: std::net::SocketAddr, extra: &[u8], request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(extra).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_listener_requires_proxy_and_still_requires_tokens() {
    let addr = start_proxy().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Plain HTTP without PROXY is dropped.
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "plain HTTP must not be served on the tunnel listener");

    let visitor = test_v2_tcp4("203.0.113.40:40000".parse().unwrap());
    let health = proxy_http(
        addr,
        &visitor,
        "GET /health HTTP/1.1\r\nHost: sync.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(health.contains("200"), "{health}");
    assert!(health.contains("\"ok\""), "{health}");

    let denied = proxy_http(
        addr,
        &visitor,
        "GET /v1/vaults/v1/pull?since=0 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(denied.contains("401"), "{denied}");

    let allowed = proxy_http(
        addr,
        &visitor,
        &format!(
            "GET /v1/vaults/v1/pull?since=0 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(allowed.contains("200"), "{allowed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "talks to a live OpenTunnel relay"]
async fn live_relay_is_optional() {}
