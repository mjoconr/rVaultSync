//! End-to-end HTTP protocol tests against a live in-process server, using
//! nothing but raw JSON — exactly what rContact / rVaultWiki clients send.

use std::path::Path;

use base64::Engine;
use rvault_sync_server::protocol::{
    Envelope, ErrorResponse, PullResponse, PushRequest, PushResponse,
};
use rvault_sync_server::{open_db, serve, state, state_with_limits, AuthConfig, Limits};

const TOKEN: &str = "test-token-0123456789abcdef";

async fn start_server(db: &Path, auth: AuthConfig) -> String {
    start_with(db, auth, Limits::default()).await
}

async fn start_with(db: &Path, auth: AuthConfig, limits: Limits) -> String {
    let conn = open_db(db).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, state_with_limits(conn, auth, limits)));
    format!("http://{addr}")
}

fn env(record: &str, device: &str, ct: &str) -> Envelope {
    Envelope {
        record_id: record.into(),
        device_id: device.into(),
        updated_at: 1,
        deleted: false,
        ciphertext: ct.into(),
    }
}

fn b64(n: usize) -> String {
    base64::engine::general_purpose::STANDARD.encode(vec![7u8; n])
}

struct Client {
    http: reqwest::Client,
    url: String,
    token: String,
}

impl Client {
    fn new(url: &str, token: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
            url: url.into(),
            token: token.into(),
        }
    }

    async fn push(&self, vault: &str, req: &PushRequest) -> reqwest::Response {
        self.http
            .post(format!("{}/v1/vaults/{vault}/push", self.url))
            .bearer_auth(&self.token)
            .json(req)
            .send()
            .await
            .unwrap()
    }

    async fn pull_raw(&self, vault: &str, query: &str) -> reqwest::Response {
        self.http
            .get(format!("{}/v1/vaults/{vault}/pull?{query}", self.url))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
    }

    async fn pull(&self, vault: &str, since: i64) -> PullResponse {
        let r = self.pull_raw(vault, &format!("since={since}")).await;
        assert_eq!(r.status(), 200);
        r.json().await.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_is_compatible_with_existing_checks() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(&dir.path().join("s.sqlite"), AuthConfig::default()).await;
    let r = reqwest::get(format!("{url}/health")).await.unwrap();
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    // rcontact-sync-update.sh / clients look for `"ok"`; `version` is parsed too.
    assert!(body.contains("\"ok\""), "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "ok");
    assert_eq!(v["service"], "rvault-sync-server");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_converge_with_optimistic_concurrency() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(
        &dir.path().join("s.sqlite"),
        AuthConfig::default().with_global_token(TOKEN),
    )
    .await;
    let a = Client::new(&url, TOKEN);
    let b = Client::new(&url, TOKEN);
    let vault = "3f2b6c1e-0000-4000-8000-000000000001";

    // Device A pushes two records.
    let r = a
        .push(
            vault,
            &PushRequest {
                base_seq: 0,
                envelopes: vec![env("rec-1", "dev-a", "AAAA"), env("rec-2", "dev-a", "BBBB")],
            },
        )
        .await;
    assert_eq!(r.status(), 200);
    let pr: PushResponse = r.json().await.unwrap();
    assert_eq!((pr.accepted, pr.latest_seq), (2, 2));

    // Device B pulls them in order.
    let page = b.pull(vault, 0).await;
    assert_eq!(page.latest_seq, 2);
    assert!(!page.has_more);
    let seqs: Vec<i64> = page.envelopes.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![1, 2]);
    assert_eq!(page.envelopes[0].envelope, env("rec-1", "dev-a", "AAAA"));

    // A edits rec-1; B, still at base 0, also edits rec-1 → 409 with latest_seq.
    assert_eq!(
        a.push(
            vault,
            &PushRequest {
                base_seq: 2,
                envelopes: vec![env("rec-1", "dev-a", "CCCC")]
            }
        )
        .await
        .status(),
        200
    );
    let r = b
        .push(
            vault,
            &PushRequest {
                base_seq: 0,
                envelopes: vec![env("rec-1", "dev-b", "DDDD")],
            },
        )
        .await;
    assert_eq!(r.status(), 409);
    let err: ErrorResponse = r.json().await.unwrap();
    assert_eq!(err.latest_seq, Some(3));

    // B pulls since 2, merges, retries with the new base → accepted.
    let page = b.pull(vault, 2).await;
    assert_eq!(page.envelopes.len(), 1);
    assert_eq!(page.envelopes[0].envelope.ciphertext, "CCCC");
    let r = b
        .push(
            vault,
            &PushRequest {
                base_seq: page.latest_seq,
                envelopes: vec![env("rec-1", "dev-b", "DDDD")],
            },
        )
        .await;
    assert_eq!(r.status(), 200);

    // Compaction keeps only the newest version of each record.
    let page = a.pull(vault, 0).await;
    let got: Vec<(&str, &str)> = page
        .envelopes
        .iter()
        .map(|e| {
            (
                e.envelope.record_id.as_str(),
                e.envelope.ciphertext.as_str(),
            )
        })
        .collect();
    assert_eq!(got, vec![("rec-2", "BBBB"), ("rec-1", "DDDD")]);

    // Tombstones round-trip with empty ciphertext.
    let mut tomb = env("rec-2", "dev-a", "");
    tomb.deleted = true;
    assert_eq!(
        a.push(
            vault,
            &PushRequest {
                base_seq: page.latest_seq,
                envelopes: vec![tomb.clone()]
            }
        )
        .await
        .status(),
        200
    );
    let page = b.pull(vault, page.latest_seq).await;
    assert_eq!(page.envelopes[0].envelope, tomb);

    // Invalid base64 / ids are rejected.
    let r = a
        .push(
            vault,
            &PushRequest {
                base_seq: 99,
                envelopes: vec![env("rec-9", "dev-a", "not base64!!")],
            },
        )
        .await;
    assert_eq!(r.status(), 400);
    let r = a
        .push(
            vault,
            &PushRequest {
                base_seq: 99,
                envelopes: vec![env("../x", "dev-a", "AAAA")],
            },
        )
        .await;
    assert_eq!(r.status(), 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pull_pages_with_optional_limit() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(
        &dir.path().join("s.sqlite"),
        AuthConfig::default().with_global_token(TOKEN),
    )
    .await;
    let c = Client::new(&url, TOKEN);
    let envs: Vec<Envelope> = (0..1200)
        .map(|i| env(&format!("rec-{i}"), "dev", "AA=="))
        .collect();
    assert_eq!(
        c.push(
            "v",
            &PushRequest {
                base_seq: 0,
                envelopes: envs
            }
        )
        .await
        .status(),
        200
    );

    // Default page: 500, has_more until the end (what existing clients use).
    let mut since = 0;
    let mut pages = Vec::new();
    loop {
        let p = c.pull("v", since).await;
        pages.push(p.envelopes.len());
        assert_eq!(p.latest_seq, 1200);
        since = p.envelopes.last().map_or(since, |e| e.seq);
        if !p.has_more {
            break;
        }
    }
    assert_eq!(pages, vec![500, 500, 200]);

    // Explicit limit, clamped to 1..=500.
    let get = |q: &'static str| {
        let c = &c;
        async move {
            let r = c.pull_raw("v", q).await;
            assert_eq!(r.status(), 200, "{q}");
            r.json::<PullResponse>().await.unwrap()
        }
    };
    let p = get("since=0&limit=10").await;
    assert_eq!(p.envelopes.len(), 10);
    assert!(p.has_more);
    assert_eq!(get("since=0&limit=0").await.envelopes.len(), 1);
    assert_eq!(get("since=0&limit=-3").await.envelopes.len(), 1);
    assert_eq!(get("since=0&limit=100000").await.envelopes.len(), 500);
    let p = get("since=1195&limit=5").await;
    assert_eq!(p.envelopes.len(), 5);
    assert!(!p.has_more);
    // `since` omitted defaults to 0; negative is treated as 0.
    assert_eq!(get("limit=3").await.envelopes[0].seq, 1);
    assert_eq!(get("since=-5&limit=3").await.envelopes[0].seq, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_is_vault_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let url = start_server(
        &dir.path().join("s.sqlite"),
        AuthConfig::default()
            .parse_vault_tokens("vault-one=vault-one-token-123456")
            .unwrap(),
    )
    .await;
    let ok = Client::new(&url, "vault-one-token-123456");
    assert!(ok.pull("vault-one", 0).await.envelopes.is_empty());
    let r = ok.pull_raw("vault-two", "since=0").await;
    assert_eq!(r.status(), 401);
    let e: ErrorResponse = r.json().await.unwrap();
    assert_eq!(e.error, "unauthorized");
    assert_eq!(
        Client::new(&url, "nope")
            .pull_raw("vault-one", "since=0")
            .await
            .status(),
        401
    );
    let r = reqwest::Client::new()
        .get(format!("{url}/v1/vaults/vault-one/pull?since=0"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "no Authorization header");
}

#[test]
fn token_spec_parsing() {
    assert!(AuthConfig::default().parse_vault_tokens("a=short").is_err());
    assert!(AuthConfig::default()
        .parse_vault_tokens("noequals")
        .is_err());
    let a = AuthConfig::default()
        .parse_vault_tokens("v1=0123456789abcdef, v2=fedcba9876543210")
        .unwrap();
    assert!(!a.is_empty());
}

#[tokio::test]
async fn default_request_limits_and_db_permissions() {
    use rvault_sync_server::{MAX_BODY, MAX_CIPHERTEXT, MAX_ENVELOPES_PER_PUSH};
    assert_eq!(MAX_CIPHERTEXT, 32 * 1024 * 1024);
    assert_eq!(MAX_BODY, 160 * 1024 * 1024);
    assert_eq!(MAX_ENVELOPES_PER_PUSH, 50_000);
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.sqlite");
    let url = start_server(&db, AuthConfig::default().with_global_token(TOKEN)).await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "server database must be owner-only");
    }
    let c = Client::new(&url, TOKEN);

    // A record larger than the old 4 MiB rContact limit is now accepted.
    let r = c
        .push(
            "vault-x",
            &PushRequest {
                base_seq: 0,
                envelopes: vec![env("big", "dev", &b64(5 * 1024 * 1024))],
            },
        )
        .await;
    assert_eq!(r.status(), 200);

    // One record over MAX_CIPHERTEXT → 413.
    let r = c
        .push(
            "vault-x",
            &PushRequest {
                base_seq: 1,
                envelopes: vec![env("rec-1", "dev", &b64(MAX_CIPHERTEXT + 1))],
            },
        )
        .await;
    assert_eq!(r.status(), 413);

    // Too many envelopes → 413.
    let many = (0..=MAX_ENVELOPES_PER_PUSH)
        .map(|_| env("rec-1", "dev", "AA=="))
        .collect();
    let r = c
        .push(
            "vault-x",
            &PushRequest {
                base_seq: 1,
                envelopes: many,
            },
        )
        .await;
    assert_eq!(r.status(), 413);

    // Whole body over MAX_BODY → rejected by the body limit before parsing.
    let r = c
        .http
        .post(format!("{url}/v1/vaults/vault-x/push"))
        .bearer_auth(TOKEN)
        .header("content-type", "application/json")
        .body(vec![b' '; MAX_BODY + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);

    // Errors never leak internals: only the fixed JSON message.
    let r = c.pull_raw(&"a".repeat(200), "since=0").await;
    assert_eq!(r.status(), 400);
    let body = r.text().await.unwrap();
    assert!(!body.contains("sqlite") && !body.contains('/'), "{body}");
}

#[tokio::test]
async fn custom_limits_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits::from_mib(1, 2).unwrap();
    assert_eq!(limits.max_ciphertext, 1024 * 1024);
    assert_eq!(limits.max_body, 2 * 1024 * 1024);
    let url = start_with(
        &dir.path().join("s.sqlite"),
        AuthConfig::default().with_global_token(TOKEN),
        limits,
    )
    .await;
    let c = Client::new(&url, TOKEN);
    let push = |n: usize| PushRequest {
        base_seq: 0,
        envelopes: vec![env("r", "d", &b64(n))],
    };
    assert_eq!(c.push("v", &push(1024 * 1024)).await.status(), 200);
    let r = c
        .push(
            "v",
            &PushRequest {
                base_seq: 1,
                envelopes: vec![env("r", "d", &b64(1024 * 1024 + 1))],
            },
        )
        .await;
    assert_eq!(r.status(), 413, "record over --max-ciphertext-mib");
    // Two 0.9 MiB records (≈2.4 MiB base64 JSON) exceed a 2 MiB body.
    let r = c
        .push(
            "v",
            &PushRequest {
                base_seq: 1,
                envelopes: vec![
                    env("a", "d", &b64(900 * 1024)),
                    env("b", "d", &b64(900 * 1024)),
                ],
            },
        )
        .await;
    assert_eq!(r.status(), 413, "body over --max-body-mib");

    assert!(Limits::from_mib(0, 1).is_err());
    assert!(Limits::from_mib(8, 4).is_err());
    assert!(Limits::from_mib(1, 5000).is_err());
    // `state` keeps the defaults.
    let _ = state(
        rvault_sync_server::open_memory_db().unwrap(),
        AuthConfig::default(),
    );
}
