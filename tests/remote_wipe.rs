//! Remote wipe and revocation signalling: `token_revoked`, `vault_wiped`,
//! `GET /status`, owner `DELETE`, targeted SSE, and CLI `vault wipe`.

use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use rvault_sync_server::protocol::{
    CreateVaultResponse, Envelope, MintMemberResponse, PullResponse, PushRequest,
    VaultStatusResponse, WipeVaultResponse,
};
use rvault_sync_server::{open_db, serve, state, store, AuthConfig};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_rvault-sync-server");
const VAULT_A: &str = "3f2b6c1e-0000-4000-8000-00000000000a";
const VAULT_B: &str = "3f2b6c1e-0000-4000-8000-00000000000b";

async fn start_server(db: &Path) -> String {
    let conn = open_db(db).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, state(conn, AuthConfig::default())));
    format!("http://{addr}")
}

fn cli(db: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.arg("--db").arg(db).args(args);
    for k in ["DB", "TOKEN", "TOKENS", "TOKEN_FILE"] {
        for p in ["RVAULT_SYNC_", "RCONTACT_SYNC_", "RVAULTWIKI_SYNC_"] {
            cmd.env_remove(format!("{p}{k}"));
        }
    }
    cmd.output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn envelope(record: &str) -> Envelope {
    Envelope {
        record_id: record.into(),
        device_id: "dev-1".into(),
        updated_at: 1,
        deleted: false,
        ciphertext: "AAAA".into(),
    }
}

async fn create_vault(url: &str, token: &str, vault_id: &str) -> CreateVaultResponse {
    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults"))
        .bearer_auth(token)
        .json(&json!({"vault_id": vault_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    r.json().await.unwrap()
}

async fn mint_member(url: &str, owner: &str, vault: &str) -> MintMemberResponse {
    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults/{vault}/tokens"))
        .bearer_auth(owner)
        .json(&json!({"label": "Bob"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    r.json().await.unwrap()
}

async fn json_status(method: &str, url: &str, token: &str) -> (u16, Value) {
    let http = reqwest::Client::new();
    let req = match method {
        "GET" => http.get(url),
        "POST" => http.post(url).json(&json!({})),
        "DELETE" => http.delete(url),
        other => panic!("bad method {other}"),
    };
    let r = req.bearer_auth(token).send().await.unwrap();
    let status = r.status().as_u16();
    let body = r.json::<Value>().await.unwrap_or(json!({}));
    (status, body)
}

struct Sse {
    resp: reqwest::Response,
    buf: String,
}

impl Sse {
    async fn connect(url: &str, vault: &str, token: &str) -> Self {
        let resp = reqwest::Client::new()
            .get(format!("{url}/v1/vaults/{vault}/events"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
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
                    continue;
                }
                match self.resp.chunk().await.unwrap() {
                    Some(chunk) => self.buf.push_str(std::str::from_utf8(&chunk).unwrap()),
                    None => panic!("stream ended"),
                }
            }
        })
        .await
        .expect("timed out waiting for an SSE event")
    }

    async fn is_quiet(&mut self) -> bool {
        tokio::time::timeout(Duration::from_millis(400), self.next())
            .await
            .is_err()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_reports_owner_member_revoked_wiped_and_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let owner = create_vault(&url, &creator.token, VAULT_A).await;
    let member = mint_member(&url, &owner.token, VAULT_A).await;

    let r = reqwest::Client::new()
        .get(format!("{url}/v1/vaults/{VAULT_A}/status"))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let st: VaultStatusResponse = r.json().await.unwrap();
    assert_eq!(st.vault_id, VAULT_A);
    assert_eq!(st.status, "active");
    assert_eq!(st.role, "owner");
    assert_eq!(st.token_id, owner.token_id);

    let r = reqwest::Client::new()
        .get(format!("{url}/v1/vaults/{VAULT_A}/status"))
        .bearer_auth(&member.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let st: VaultStatusResponse = r.json().await.unwrap();
    assert_eq!(st.role, "member");
    assert_eq!(st.token_id, member.token_id);
    assert_eq!(st.label, "Bob");

    let (st, body) = json_status(
        "GET",
        &format!("{url}/v1/vaults/{VAULT_A}/status"),
        "not-a-real-token-0123456789",
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(body["error"], "unauthorized");

    let r = reqwest::Client::new()
        .post(format!(
            "{url}/v1/vaults/{VAULT_A}/tokens/{}/revoke",
            member.token_id
        ))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (st, body) = json_status(
        "GET",
        &format!("{url}/v1/vaults/{VAULT_A}/status"),
        &member.token,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(body["error"], "token_revoked");

    // Cross-vault: revoked token of A must not leak B.
    let _owner_b = create_vault(&url, &creator.token, VAULT_B).await;
    let (st, body) = json_status(
        "GET",
        &format!("{url}/v1/vaults/{VAULT_B}/status"),
        &member.token,
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(body["error"], "unauthorized");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_notifies_only_that_member_over_sse() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let owner = create_vault(&url, &creator.token, VAULT_A).await;
    let member = mint_member(&url, &owner.token, VAULT_A).await;

    let mut owner_sse = Sse::connect(&url, VAULT_A, &owner.token).await;
    let mut member_sse = Sse::connect(&url, VAULT_A, &member.token).await;
    assert_eq!(owner_sse.next().await.0, "ready");
    assert_eq!(member_sse.next().await.0, "ready");

    let r = reqwest::Client::new()
        .post(format!(
            "{url}/v1/vaults/{VAULT_A}/tokens/{}/revoke",
            member.token_id
        ))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let (name, data) = member_sse.next().await;
    assert_eq!(name, "token_revoked");
    assert_eq!(data["vault_id"], VAULT_A);
    assert_eq!(data["reason"], "token_revoked");
    assert!(owner_sse.is_quiet().await, "owner SSE must stay open");

    for path in [
        format!("{url}/v1/vaults/{VAULT_A}/pull?since=0"),
        format!("{url}/v1/vaults/{VAULT_A}/status"),
    ] {
        let (st, body) = json_status("GET", &path, &member.token).await;
        assert_eq!(st, 403, "{path}");
        assert_eq!(body["error"], "token_revoked");
    }
    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults/{VAULT_A}/push"))
        .bearer_auth(&member.token)
        .json(&PushRequest {
            base_seq: 0,
            envelopes: vec![envelope("rec-x")],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"], "token_revoked");

    // Owner keeps syncing.
    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults/{VAULT_A}/push"))
        .bearer_auth(&owner.token)
        .json(&PushRequest {
            base_seq: 0,
            envelopes: vec![envelope("rec-1")],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (name, _) = owner_sse.next().await;
    assert_eq!(name, "update");
    let r = reqwest::Client::new()
        .get(format!("{url}/v1/vaults/{VAULT_A}/pull?since=0"))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let pulled: PullResponse = r.json().await.unwrap();
    assert_eq!(pulled.envelopes.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_wipe_purges_broadcasts_and_returns_gone() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let owner = create_vault(&url, &creator.token, VAULT_A).await;
    let owner_b = create_vault(&url, &creator.token, VAULT_B).await;
    let member = mint_member(&url, &owner.token, VAULT_A).await;

    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults/{VAULT_A}/push"))
        .bearer_auth(&owner.token)
        .json(&PushRequest {
            base_seq: 0,
            envelopes: vec![envelope("rec-1")],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let (st, body) = json_status(
        "DELETE",
        &format!("{url}/v1/vaults/{VAULT_A}"),
        &member.token,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(body["error"], "forbidden");

    let (st, body) = json_status(
        "DELETE",
        &format!("{url}/v1/vaults/{VAULT_A}"),
        &owner_b.token,
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(body["error"], "unauthorized");

    let mut owner_sse = Sse::connect(&url, VAULT_A, &owner.token).await;
    let mut member_sse = Sse::connect(&url, VAULT_A, &member.token).await;
    assert_eq!(owner_sse.next().await.0, "ready");
    assert_eq!(member_sse.next().await.0, "ready");

    let r = reqwest::Client::new()
        .delete(format!("{url}/v1/vaults/{VAULT_A}"))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let wiped: WipeVaultResponse = r.json().await.unwrap();
    assert_eq!(wiped.vault_id, VAULT_A);
    assert_eq!(wiped.status, "wiped");
    assert!(wiped.wiped_at > 0);

    for sse in [&mut owner_sse, &mut member_sse] {
        let (name, data) = sse.next().await;
        assert_eq!(name, "vault_wiped");
        assert_eq!(data["vault_id"], VAULT_A);
        assert_eq!(data["reason"], "vault_wiped");
    }

    let conn = open_db(&db).unwrap();
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM envelopes WHERE vault_id = ?1",
            rusqlite::params![VAULT_A],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
    drop(conn);

    for token in [&owner.token, &member.token] {
        for path in [
            format!("{url}/v1/vaults/{VAULT_A}/pull?since=0"),
            format!("{url}/v1/vaults/{VAULT_A}/status"),
            format!("{url}/v1/vaults/{VAULT_A}/events"),
        ] {
            let (st, body) = json_status("GET", &path, token).await;
            assert_eq!(st, 410, "{path}");
            assert_eq!(body["error"], "vault_wiped");
            assert_eq!(body["vault_id"], VAULT_A);
            assert_eq!(body["wiped_at"], wiped.wiped_at);
        }
        let r = reqwest::Client::new()
            .post(format!("{url}/v1/vaults/{VAULT_A}/push"))
            .bearer_auth(token)
            .json(&PushRequest {
                base_seq: 0,
                envelopes: vec![envelope("rec-2")],
            })
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 410);
    }

    let (st, body) = json_status(
        "GET",
        &format!("{url}/v1/vaults/{VAULT_A}/tokens"),
        &owner.token,
    )
    .await;
    assert_eq!(st, 410);
    assert_eq!(body["error"], "vault_wiped");

    let (st, body) = json_status(
        "GET",
        &format!("{url}/v1/vaults/{VAULT_A}/status"),
        "totally-unknown-token-0123456789",
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(body["error"], "unauthorized");

    // Other vault is unaffected.
    let r = reqwest::Client::new()
        .get(format!("{url}/v1/vaults/{VAULT_B}/status"))
        .bearer_auth(&owner_b.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_vault_wipe_matches_http_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let owner = create_vault(&url, &creator.token, VAULT_A).await;
    let member = mint_member(&url, &owner.token, VAULT_A).await;
    drop(admin);

    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults/{VAULT_A}/push"))
        .bearer_auth(&owner.token)
        .json(&PushRequest {
            base_seq: 0,
            envelopes: vec![envelope("rec-1")],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let mut member_sse = Sse::connect(&url, VAULT_A, &member.token).await;
    assert_eq!(member_sse.next().await.0, "ready");

    let o = cli(&db, &["vault", "wipe", VAULT_A]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("wiped vault"));

    let (name, data) = member_sse.next().await;
    assert_eq!(name, "vault_wiped");
    assert_eq!(data["reason"], "vault_wiped");

    let (st, body) = json_status(
        "GET",
        &format!("{url}/v1/vaults/{VAULT_A}/status"),
        &owner.token,
    )
    .await;
    assert_eq!(st, 410);
    assert_eq!(body["error"], "vault_wiped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_token_revoke_closes_live_sse() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let owner = store::create_token(&admin, VAULT_A, "Owner").unwrap();
    let member = store::mint_member_token(&admin, VAULT_A, "Bob").unwrap();
    drop(admin);

    let mut owner_sse = Sse::connect(&url, VAULT_A, &owner.token).await;
    let mut member_sse = Sse::connect(&url, VAULT_A, &member.token).await;
    assert_eq!(owner_sse.next().await.0, "ready");
    assert_eq!(member_sse.next().await.0, "ready");

    let o = cli(&db, &["token", "revoke", &member.info.id]);
    assert!(o.status.success(), "{}", stderr(&o));

    let (name, data) = member_sse.next().await;
    assert_eq!(name, "token_revoked");
    assert_eq!(data["reason"], "token_revoked");
    assert!(owner_sse.is_quiet().await);

    let (st, body) = json_status(
        "GET",
        &format!("{url}/v1/vaults/{VAULT_A}/pull?since=0"),
        &member.token,
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(body["error"], "token_revoked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_migration_database_gains_wiped_vaults_table() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("legacy.sqlite");
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE envelopes (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 vault_id TEXT NOT NULL,
                 record_id TEXT NOT NULL,
                 device_id TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 deleted INTEGER NOT NULL,
                 ciphertext BLOB NOT NULL,
                 received_at INTEGER NOT NULL
             );
             CREATE TABLE vault_tokens (
                 id TEXT PRIMARY KEY,
                 vault_id TEXT NOT NULL,
                 label TEXT NOT NULL DEFAULT '',
                 token_hash TEXT NOT NULL UNIQUE,
                 created_at INTEGER NOT NULL,
                 last_used_at INTEGER,
                 revoked_at INTEGER
             );",
        )
        .unwrap();
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(token.as_bytes())
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>();
        c.execute(
            "INSERT INTO vault_tokens (id, vault_id, label, token_hash, created_at)
             VALUES ('00112233aabbccdd', ?1, 'Laptop', ?2, 1000)",
            rusqlite::params![VAULT_A, hash],
        )
        .unwrap();
    }

    let url = start_server(&db).await;
    let r = reqwest::Client::new()
        .get(format!("{url}/v1/vaults/{VAULT_A}/status"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let st: VaultStatusResponse = r.json().await.unwrap();
    assert_eq!(st.role, "owner");

    let conn = open_db(&db).unwrap();
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='wiped_vaults'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1);
}
