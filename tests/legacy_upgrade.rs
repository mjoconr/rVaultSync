//! In-place upgrade from an `rcontact-sync-server` v0.3.x (or
//! `rvaultwiki-sync-server`) database and environment.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rusqlite::{params, Connection};
use rvault_sync_server::protocol::{PullResponse, PushRequest, PushResponse};
use rvault_sync_server::{open_db, serve, state, store, AuthConfig};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_rvault-sync-server");
const VAULT: &str = "3f2b6c1e-0000-4000-8000-0000000000aa";
const LEGACY_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Exactly the schema `rcontact-sync-server` v0.3.x creates — no `vault_meta`.
fn create_legacy_db(path: &Path) {
    let c = Connection::open(path).unwrap();
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE envelopes (
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             vault_id TEXT NOT NULL,
             record_id TEXT NOT NULL,
             device_id TEXT NOT NULL,
             updated_at INTEGER NOT NULL,
             deleted INTEGER NOT NULL,
             ciphertext BLOB NOT NULL,
             received_at INTEGER NOT NULL
         );
         CREATE INDEX idx_env_vault_seq ON envelopes(vault_id, seq);
         CREATE INDEX idx_env_vault_record ON envelopes(vault_id, record_id, seq);
         CREATE TABLE vault_tokens (
             id TEXT PRIMARY KEY,
             vault_id TEXT NOT NULL,
             label TEXT NOT NULL DEFAULT '',
             token_hash TEXT NOT NULL UNIQUE,
             created_at INTEGER NOT NULL,
             last_used_at INTEGER,
             revoked_at INTEGER
         );
         CREATE INDEX idx_tokens_vault ON vault_tokens(vault_id, revoked_at);",
    )
    .unwrap();
    for (rec, ct) in [("__keyring__", b"KEYRING".as_slice()), ("rec-1", b"hello")] {
        c.execute(
            "INSERT INTO envelopes (vault_id, record_id, device_id, updated_at, deleted, ciphertext, received_at)
             VALUES (?1, ?2, 'dev-old', 1, 0, ?3, 1000)",
            params![VAULT, rec, ct],
        )
        .unwrap();
    }
    c.execute(
        "INSERT INTO vault_tokens (id, vault_id, label, token_hash, created_at)
         VALUES ('00112233aabbccdd', ?1, 'Laptop', ?2, 1000)",
        params![VAULT, hex(&Sha256::digest(LEGACY_TOKEN.as_bytes()))],
    )
    .unwrap();
}

fn tables(path: &Path) -> Vec<String> {
    let c = Connection::open(path).unwrap();
    let mut st = c
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_rcontact_database_upgrades_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    create_legacy_db(&db);
    assert_eq!(tables(&db), vec!["envelopes", "vault_tokens"]);

    let conn = open_db(&db).unwrap();
    assert_eq!(
        tables(&db),
        vec![
            "creator_tokens",
            "creator_vaults",
            "envelopes",
            "invite_bundle_invites",
            "invite_bundles",
            "member_invites",
            "vault_meta",
            "vault_tokens",
            "wiped_vaults",
        ],
        "migration adds vault_meta, roles, creator tokens, member invites, wipe tombstones and invite bundles"
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, state(conn, AuthConfig::default())));
    let http = reqwest::Client::new();

    // Existing token authenticates; existing envelopes pull byte-for-byte.
    let r = http
        .get(format!("{url}/v1/vaults/{VAULT}/pull?since=0"))
        .bearer_auth(LEGACY_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let page: PullResponse = r.json().await.unwrap();
    assert_eq!(page.latest_seq, 2);
    assert_eq!(page.envelopes.len(), 2);
    assert_eq!(page.envelopes[0].envelope.record_id, "__keyring__");
    assert_eq!(page.envelopes[1].envelope.ciphertext, "aGVsbG8="); // base64("hello")

    // Push continues the same sequence.
    let r = http
        .post(format!("{url}/v1/vaults/{VAULT}/push"))
        .bearer_auth(LEGACY_TOKEN)
        .json(&PushRequest {
            base_seq: 2,
            envelopes: vec![rvault_sync_server::protocol::Envelope {
                record_id: "rec-2".into(),
                device_id: "dev-new".into(),
                updated_at: 2,
                deleted: false,
                ciphertext: "AAEC".into(),
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let pr: PushResponse = r.json().await.unwrap();
    assert_eq!((pr.accepted, pr.latest_seq), (1, 3));

    // Admin view: an untagged legacy vault works with empty app/note…
    let mut admin = open_db(&db).unwrap(); // re-opening is idempotent
    let v = store::list_vaults(&admin).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].vault_id, VAULT);
    assert_eq!((v[0].app.as_str(), v[0].note.as_str()), ("", ""));
    assert_eq!(v[0].active_records, 3);
    assert_eq!(v[0].active_tokens, 1);
    let t = store::list_tokens(&admin, Some(VAULT)).unwrap();
    assert_eq!(t[0].label, "Laptop");
    assert_eq!(t[0].role, store::TokenRole::Owner);
    assert!(t[0].last_used_at.is_some(), "legacy token use recorded");

    // …and can be tagged without touching tokens or envelopes.
    store::set_vault_meta(&admin, VAULT, Some("rContact"), Some("Family contacts")).unwrap();
    let v = store::list_vaults(&admin).unwrap();
    assert_eq!(v[0].app, "rContact");
    assert_eq!(v[0].note, "Family contacts");
    assert_eq!(v[0].active_records, 3);
    let r = http
        .get(format!("{url}/v1/vaults/{VAULT}/pull?since=0"))
        .bearer_auth(LEGACY_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "tagging never affects auth");

    // Legacy-style rotate still works and applies live.
    let (new, n) = store::rotate_token(&mut admin, VAULT, None).unwrap();
    assert_eq!(n, 1);
    assert_eq!(new.info.label, "Laptop");
    let status = |tok: String| {
        let http = http.clone();
        let url = url.clone();
        async move {
            http.get(format!("{url}/v1/vaults/{VAULT}/pull?since=0"))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(status(LEGACY_TOKEN.into()).await, 403);
    assert_eq!(status(new.token.to_string()).await, 200);
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_health(url: &str) -> serde_json::Value {
    for _ in 0..100 {
        if let Ok(r) = reqwest::get(format!("{url}/health")).await {
            return r.json().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server did not come up at {url}");
}

fn spawn(envs: &[(&str, String)]) -> Server {
    let mut cmd = Command::new(BIN);
    for p in ["RVAULT_SYNC_", "RCONTACT_SYNC_", "RVAULTWIKI_SYNC_"] {
        for k in [
            "DB",
            "BIND",
            "TOKEN",
            "TOKENS",
            "TOKEN_FILE",
            "MAX_CIPHERTEXT_MIB",
            "MAX_BODY_MIB",
            "TUNNEL",
            "TUNNEL_API",
            "TUNNEL_ROUTE",
            "TUNNEL_DIR",
        ] {
            cmd.env_remove(format!("{p}{k}"));
        }
    }
    cmd.envs(envs.iter().map(|(k, v)| (*k, v)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Server(cmd.spawn().unwrap())
}

/// An unchanged `/etc/rcontact/sync.env` (RCONTACT_SYNC_*) keeps working.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_rcontact_env_vars_are_honoured() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("legacy.sqlite");
    create_legacy_db(&db);
    let port = free_port();
    let _srv = spawn(&[
        ("RCONTACT_SYNC_DB", db.display().to_string()),
        ("RCONTACT_SYNC_BIND", format!("127.0.0.1:{port}")),
        (
            "RCONTACT_SYNC_TOKEN",
            "legacy-global-token-0123456789".into(),
        ),
        ("RVAULT_SYNC_TOKEN", String::new()), // empty new-style var = unset
    ]);
    let url = format!("http://127.0.0.1:{port}");
    let h = wait_health(&url).await;
    assert_eq!(h["status"], "ok");
    let http = reqwest::Client::new();
    for tok in [LEGACY_TOKEN, "legacy-global-token-0123456789"] {
        let r = http
            .get(format!("{url}/v1/vaults/{VAULT}/pull?since=0"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let p: PullResponse = r.json().await.unwrap();
        assert_eq!(p.envelopes.len(), 2, "served from the legacy DB");
    }
}

/// `RVAULTWIKI_SYNC_*` works too, and `RVAULT_SYNC_*` wins over both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_env_vars_win_over_legacy_ones() {
    let dir = tempfile::tempdir().unwrap();
    let new_db = dir.path().join("new.sqlite");
    let port = free_port();
    let _srv = spawn(&[
        ("RVAULT_SYNC_DB", new_db.display().to_string()),
        (
            "RVAULTWIKI_SYNC_DB",
            dir.path().join("wiki.sqlite").display().to_string(),
        ),
        ("RVAULTWIKI_SYNC_BIND", format!("127.0.0.1:{port}")),
        ("RVAULTWIKI_SYNC_MAX_CIPHERTEXT_MIB", "1".into()),
        ("RVAULT_SYNC_TOKEN", "new-global-token-0123456789".into()),
        ("RCONTACT_SYNC_TOKEN", "old-global-token-0123456789".into()),
    ]);
    let url = format!("http://127.0.0.1:{port}");
    wait_health(&url).await;
    assert!(new_db.exists());
    assert!(!dir.path().join("wiki.sqlite").exists());
    let http = reqwest::Client::new();
    let st = |tok: &'static str| {
        let http = http.clone();
        let url = url.clone();
        async move {
            http.get(format!("{url}/v1/vaults/v/pull?since=0"))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(st("new-global-token-0123456789").await, 200);
    assert_eq!(st("old-global-token-0123456789").await, 401);
    // Legacy RVAULTWIKI_SYNC_MAX_CIPHERTEXT_MIB=1 applied.
    use base64::Engine;
    let r = http
        .post(format!("{url}/v1/vaults/v/push"))
        .bearer_auth("new-global-token-0123456789")
        .json(&PushRequest {
            base_seq: 0,
            envelopes: vec![rvault_sync_server::protocol::Envelope {
                record_id: "r".into(),
                device_id: "d".into(),
                updated_at: 1,
                deleted: false,
                ciphertext: base64::engine::general_purpose::STANDARD
                    .encode(vec![0u8; 1024 * 1024 + 1]),
            }],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
}
