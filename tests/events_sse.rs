//! `GET /v1/vaults/{vault_id}/events`: zero-knowledge live-update stream.

use std::path::Path;
use std::time::Duration;

use rvault_sync_server::protocol::{Envelope, PushRequest, PushResponse};
use rvault_sync_server::{open_db, serve, state, AuthConfig};
use serde_json::Value;

const TOKEN_A: &str = "token-for-vault-a-0123456789";
const TOKEN_B: &str = "token-for-vault-b-0123456789";

async fn start_server(db: &Path) -> String {
    let auth = AuthConfig::default()
        .with_vault_token("vault-a", TOKEN_A)
        .with_vault_token("vault-b", TOKEN_B);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, state(open_db(db).unwrap(), auth)));
    format!("http://{addr}")
}

fn envelope(record: &str) -> Envelope {
    Envelope {
        record_id: record.into(),
        device_id: "dev-1".into(),
        updated_at: 1,
        deleted: false,
        // "AAAA" is valid base64: opaque bytes to the server.
        ciphertext: "AAAA".into(),
    }
}

async fn push(url: &str, vault: &str, token: &str, records: &[&str]) -> PushResponse {
    let req = PushRequest {
        base_seq: 0,
        envelopes: records.iter().map(|r| envelope(r)).collect(),
    };
    let resp = reqwest::Client::new()
        .post(format!("{url}/v1/vaults/{vault}/push"))
        .bearer_auth(token)
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.json().await.unwrap()
}

async fn open_events(url: &str, vault: &str, token: Option<&str>) -> reqwest::Response {
    let mut req = reqwest::Client::new().get(format!("{url}/v1/vaults/{vault}/events"));
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    req.send().await.unwrap()
}

/// A parsed SSE stream: yields `(event, json data)` pairs, skipping comments
/// such as keepalives.
struct Sse {
    resp: reqwest::Response,
    buf: String,
}

impl Sse {
    async fn connect(url: &str, vault: &str, token: &str) -> Self {
        let resp = open_events(url, vault, Some(token)).await;
        assert_eq!(resp.status(), 200);
        Self {
            resp,
            buf: String::new(),
        }
    }

    async fn next(&mut self) -> (String, Value) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(end) = self.buf.find("\n\n") {
                    let block: String = self.buf.drain(..end + 2).collect();
                    let mut name = None;
                    let mut data = None;
                    for line in block.lines() {
                        if let Some(v) = line.strip_prefix("event:") {
                            name = Some(v.trim().to_string());
                        } else if let Some(v) = line.strip_prefix("data:") {
                            data = Some(serde_json::from_str(v.trim()).unwrap());
                        }
                    }
                    if let (Some(n), Some(d)) = (name, data) {
                        return (n, d);
                    }
                    continue; // comment-only block (keepalive)
                }
                let chunk = self.resp.chunk().await.unwrap().expect("stream ended");
                self.buf.push_str(std::str::from_utf8(&chunk).unwrap());
            }
        })
        .await
        .expect("timed out waiting for an SSE event")
    }

    /// True if no event arrives within a short window.
    async fn is_quiet(&mut self) -> bool {
        tokio::time::timeout(Duration::from_millis(400), self.next())
            .await
            .is_err()
    }
}

#[tokio::test]
async fn events_require_a_valid_token_for_that_vault() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite")).await;

    assert_eq!(open_events(&url, "vault-a", None).await.status(), 401);
    assert_eq!(
        open_events(&url, "vault-a", Some("not-a-real-token-123456"))
            .await
            .status(),
        401
    );
    // Vault B's token must not open vault A's stream.
    assert_eq!(
        open_events(&url, "vault-a", Some(TOKEN_B)).await.status(),
        401
    );
    // Malformed vault id.
    assert_eq!(
        open_events(&url, "bad%20vault", Some(TOKEN_A))
            .await
            .status(),
        400
    );
}

#[tokio::test]
async fn response_headers_suit_reverse_proxies() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite")).await;
    let resp = open_events(&url, "vault-a", Some(TOKEN_A)).await;
    assert_eq!(resp.status(), 200);
    let h = resp.headers();
    assert_eq!(h["content-type"], "text/event-stream");
    assert_eq!(h["cache-control"], "no-cache");
    assert_eq!(h["x-accel-buffering"], "no");
}

#[tokio::test]
async fn ready_event_reports_the_current_seq() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite")).await;

    let mut empty = Sse::connect(&url, "vault-a", TOKEN_A).await;
    let (name, data) = empty.next().await;
    assert_eq!(name, "ready");
    assert_eq!(data, serde_json::json!({"seq": 0}));

    let pushed = push(&url, "vault-a", TOKEN_A, &["r1", "r2", "r3"]).await;
    let mut later = Sse::connect(&url, "vault-a", TOKEN_A).await;
    let (name, data) = later.next().await;
    assert_eq!(name, "ready");
    assert_eq!(data, serde_json::json!({"seq": pushed.latest_seq}));
}

#[tokio::test]
async fn push_delivers_an_update_with_seq_and_count_only() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite")).await;
    let mut a = Sse::connect(&url, "vault-a", TOKEN_A).await;
    let mut a2 = Sse::connect(&url, "vault-a", TOKEN_A).await;
    assert_eq!(a.next().await.0, "ready");
    assert_eq!(a2.next().await.0, "ready");

    let pushed = push(&url, "vault-a", TOKEN_A, &["r1", "r2"]).await;
    for sse in [&mut a, &mut a2] {
        let (name, data) = sse.next().await;
        assert_eq!(name, "update");
        assert_eq!(
            data,
            serde_json::json!({"seq": pushed.latest_seq, "count": 2})
        );
    }

    let pushed = push(&url, "vault-a", TOKEN_A, &["r3"]).await;
    let (name, data) = a.next().await;
    assert_eq!(name, "update");
    assert_eq!(
        data,
        serde_json::json!({"seq": pushed.latest_seq, "count": 1})
    );
    // Nothing but seq/count ever leaves the server on this stream.
    assert_eq!(data.as_object().unwrap().len(), 2);
}

#[tokio::test]
async fn an_empty_push_sends_no_update() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite")).await;
    let mut a = Sse::connect(&url, "vault-a", TOKEN_A).await;
    assert_eq!(a.next().await.0, "ready");
    push(&url, "vault-a", TOKEN_A, &[]).await;
    assert!(a.is_quiet().await);
}

#[tokio::test]
async fn vaults_are_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite")).await;
    let mut a = Sse::connect(&url, "vault-a", TOKEN_A).await;
    let mut b = Sse::connect(&url, "vault-b", TOKEN_B).await;
    assert_eq!(a.next().await.0, "ready");
    assert_eq!(b.next().await.0, "ready");

    let pushed = push(&url, "vault-b", TOKEN_B, &["r1"]).await;
    let (name, data) = b.next().await;
    assert_eq!(name, "update");
    assert_eq!(
        data,
        serde_json::json!({"seq": pushed.latest_seq, "count": 1})
    );
    assert!(a.is_quiet().await, "vault A must not hear about vault B");
}

#[tokio::test]
async fn slow_listener_catches_up_with_the_latest_seq() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite")).await;
    // Connected but never read: its channel overflows while we keep pushing.
    let mut slow = Sse::connect(&url, "vault-a", TOKEN_A).await;
    let mut last = 0;
    for i in 0..150 {
        last = push(&url, "vault-a", TOKEN_A, &[&format!("r{i}")])
            .await
            .latest_seq;
    }
    let mut newest = 0;
    loop {
        let (name, data) = slow.next().await;
        if name == "update" {
            newest = data["seq"].as_i64().unwrap();
        }
        if newest == last {
            break;
        }
    }
    assert_eq!(newest, last);
}
