//! Invite-bundle endpoints: create, upload, list, revoke, params, redeem, confirm.

use std::path::Path;
use std::process::{Command, Output};

use base64::Engine;
use rvault_sync_server::{open_db, serve, state, store, AuthConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_rvault-sync-server");
const SHARED: &str = "3f2b6c1e-0000-4000-8000-0000000000aa";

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

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

const AUTH_KEY: [u8; 32] = [0x11; 32];
const TOKEN_P: [u8; 32] = [0x22; 32];
const RETRY_R: [u8; 32] = [0x33; 32];

fn payload_body(id: &str) -> Value {
    json!({
        "id": id,
        "ciphertext": b64(b"demo-ciphertext"),
        "salt": b64(&[9u8; 16]),
        "kdf": {"alg": "argon2id", "m": 65536, "t": 3, "p": 1},
        "auth_hash": sha256_hex(&AUTH_KEY),
    })
}

async fn mint_inner_invite(url: &str, owner: &str) -> (String, String) {
    let http = reqwest::Client::new();
    let r = http
        .post(format!("{url}/v1/vaults/{SHARED}/invites"))
        .bearer_auth(owner)
        .json(&json!({"label": "Pat", "expires_in_secs": 7 * 24 * 60 * 60}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let v: Value = r.json().await.unwrap();
    (
        v["invite_id"].as_str().unwrap().to_string(),
        v["code"].as_str().unwrap().to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creator_creates_uploads_lists_and_revokes_a_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "admin phone", None, Some(2)).unwrap();
    let other = store::create_creator_token(&admin, "other phone", None, None).unwrap();
    let owner = store::create_token(&admin, SHARED, "Owner").unwrap();
    let (invite_id, invite_code) = mint_inner_invite(&url, owner.token.as_str()).await;
    let http = reqwest::Client::new();

    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({
            "app": " rCamMonitor ",
            "label": " Pat laptop ",
            "invites": [{"vault_id": SHARED, "invite_id": invite_id}],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let created: Value = r.json().await.unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    let secret = created["server_secret"].as_str().unwrap().to_string();
    assert_eq!(id.len(), 32);
    assert_eq!(secret.len(), 64);
    assert!(created["expires_at"].as_i64().unwrap() > 0);

    let r = http
        .put(format!("{url}/v1/invite-bundles/payload"))
        .bearer_auth(creator.token.as_str())
        .json(&payload_body(&id))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let uploaded: Value = r.json().await.unwrap();
    assert_eq!(uploaded["has_payload"], true);
    assert_eq!(uploaded["app"], "rCamMonitor");
    assert_eq!(uploaded["label"], "Pat laptop");
    assert!(uploaded.get("server_secret").is_none());
    assert!(uploaded.get("ciphertext").is_none());
    assert!(uploaded.get("salt").is_none());

    let r = http
        .put(format!("{url}/v1/invite-bundles/payload"))
        .bearer_auth(creator.token.as_str())
        .json(&payload_body(&id))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);

    let r = http
        .get(format!("{url}/v1/invite-bundles"))
        .bearer_auth(creator.token.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let listed: Value = r.json().await.unwrap();
    assert_eq!(listed["bundles"].as_array().unwrap().len(), 1);
    let dump = listed.to_string();
    assert!(!dump.contains(&secret));
    assert!(!dump.contains("demo-ciphertext"));
    assert!(!dump.contains(&invite_code));

    let r = http
        .get(format!("{url}/v1/invite-bundles"))
        .bearer_auth(other.token.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let other_list: Value = r.json().await.unwrap();
    assert!(other_list["bundles"].as_array().unwrap().is_empty());

    let r = http
        .put(format!("{url}/v1/invite-bundles/payload"))
        .bearer_auth(other.token.as_str())
        .json(&payload_body(&id))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    let r = http
        .post(format!("{url}/v1/invite-bundles/revoke"))
        .bearer_auth(other.token.as_str())
        .json(&json!({"id": id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    let r = http
        .post(format!("{url}/v1/invite-bundles/revoke"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({"id": id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let revoked: Value = r.json().await.unwrap();
    assert_eq!(revoked["state"], "revoked");

    let invite = store::get_member_invite(&admin, &invite_id)
        .unwrap()
        .unwrap();
    assert!(invite.revoked_at.is_some());
    let stored: Option<String> = admin
        .query_row(
            "SELECT server_secret FROM invite_bundles WHERE id = ?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(stored.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_kdf_quota_auth_and_body_cap() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, Some(1)).unwrap();
    let owner = store::create_token(&admin, SHARED, "Owner").unwrap();
    let http = reqwest::Client::new();

    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .json(&json!({"app": "rCamMonitor"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .bearer_auth(owner.token.as_str())
        .json(&json!({"app": "rCamMonitor"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({"app": "rCamMonitor", "label": "Pat"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let created: Value = r.json().await.unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let r = http
        .post(format!("{url}/v1/vaults"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "open bundle holds the only quota slot");

    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({"app": "rCamMonitor"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"], "quota exceeded");

    for bad in [
        json!({"id": id, "ciphertext": b64(b"x"), "salt": b64(&[1u8; 16]), "kdf": {"alg": "argon2i", "m": 65536, "t": 3, "p": 1}, "auth_hash": "22".repeat(32)}),
        json!({"id": id, "ciphertext": b64(b"x"), "salt": b64(&[1u8; 16]), "kdf": {"alg": "argon2id", "m": 1024, "t": 3, "p": 1}, "auth_hash": "22".repeat(32)}),
        json!({"id": id, "ciphertext": b64(b"x"), "salt": b64(&[1u8; 16]), "kdf": {"alg": "argon2id", "m": 65536, "t": 1, "p": 1}, "auth_hash": "22".repeat(32)}),
        json!({"id": id, "ciphertext": b64(b"x"), "salt": b64(&[1u8; 8]), "kdf": {"alg": "argon2id", "m": 65536, "t": 3, "p": 1}, "auth_hash": "22".repeat(32)}),
    ] {
        let r = http
            .put(format!("{url}/v1/invite-bundles/payload"))
            .bearer_auth(creator.token.as_str())
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{bad}");
    }

    let huge = "x".repeat(20 * 1024);
    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .bearer_auth(creator.token.as_str())
        .header("content-type", "application/json")
        .body(huge)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);

    let r = http
        .post(format!("{url}/v1/invite-bundles/revoke"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({"id": id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let r = http
        .post(format!("{url}/v1/vaults"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        201,
        "revoking the bundle releases the reservation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_vault_and_invite_endpoints_still_work() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let http = reqwest::Client::new();
    let r = http
        .post(format!("{url}/v1/vaults"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({"label": "Demo"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let created: Value = r.json().await.unwrap();
    let vault = created["vault_id"].as_str().unwrap();
    let token = created["token"].as_str().unwrap();
    let r = http
        .get(format!("{url}/v1/vaults/{vault}/status"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = http.get(format!("{url}/health")).send().await.unwrap();
    assert_eq!(r.status(), 200);
}

#[test]
fn v054_database_gains_invite_bundle_tables() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    {
        let c = rusqlite::Connection::open(&db).unwrap();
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
             CREATE TABLE vault_tokens (
                 id TEXT PRIMARY KEY,
                 vault_id TEXT NOT NULL,
                 label TEXT NOT NULL DEFAULT '',
                 token_hash TEXT NOT NULL UNIQUE,
                 created_at INTEGER NOT NULL,
                 last_used_at INTEGER,
                 revoked_at INTEGER,
                 role TEXT NOT NULL DEFAULT 'owner'
             );
             CREATE TABLE vault_meta (
                 vault_id TEXT PRIMARY KEY,
                 app TEXT NOT NULL DEFAULT '',
                 note TEXT NOT NULL DEFAULT '',
                 updated_at INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE creator_tokens (
                 id TEXT PRIMARY KEY,
                 label TEXT NOT NULL DEFAULT '',
                 token_hash TEXT NOT NULL UNIQUE,
                 created_at INTEGER NOT NULL,
                 last_used_at INTEGER,
                 revoked_at INTEGER,
                 expires_at INTEGER,
                 max_vaults INTEGER
             );
             CREATE TABLE creator_vaults (
                 vault_id TEXT PRIMARY KEY,
                 creator_id TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE member_invites (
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
             CREATE TABLE wiped_vaults (
                 vault_id TEXT PRIMARY KEY,
                 wiped_at INTEGER NOT NULL
             );
             INSERT INTO vault_tokens (id, vault_id, label, token_hash, created_at, role)
             VALUES ('00112233aabbccdd', 'vault-demo', 'Laptop',
                     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 'owner');",
        )
        .unwrap();
    }
    let conn = open_db(&db).unwrap();
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='invite_bundles'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1);
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='invite_bundle_invites'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        store::get_token(&conn, "00112233aabbccdd")
            .unwrap()
            .unwrap()
            .vault_id,
        "vault-demo"
    );
    drop(conn);
    let conn = open_db(&db).unwrap();
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM invite_bundles", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[test]
fn cli_lists_and_revokes_bundles_without_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let conn = open_db(&db).unwrap();
    let creator = store::create_creator_token(&conn, "demo", None, None).unwrap();
    drop(conn);
    let mut conn = open_db(&db).unwrap();
    let created = rvault_sync_server::bundle::create_bundle(
        &mut conn,
        &creator.info.id,
        "rCamMonitor",
        "Pat",
        None,
        &[],
    )
    .unwrap();
    drop(conn);

    let o = cli(&db, &["bundle", "list"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains(&created.info.id));
    assert!(!out.contains(&*created.server_secret));

    let o = cli(&db, &["bundle", "revoke", &created.info.id]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = cli(&db, &["bundle", "list"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("revoked"));
}

async fn ready_bundle(url: &str, creator: &str) -> (String, String) {
    let http = reqwest::Client::new();
    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .bearer_auth(creator)
        .json(&json!({"app": "rCamMonitor", "label": "Pat laptop"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let created: Value = r.json().await.unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    let secret = created["server_secret"].as_str().unwrap().to_string();
    let r = http
        .put(format!("{url}/v1/invite-bundles/payload"))
        .bearer_auth(creator)
        .json(&payload_body(&id))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    (id, secret)
}

fn redeem_body(id: &str, auth: &[u8; 32], token: &[u8; 32], retry: &[u8; 32]) -> Value {
    // T_p and R are 32 random bytes encoded as 64 hex characters. The server
    // stores SHA-256 of those hex strings, matching existing token auth.
    json!({
        "id": id,
        "auth_key": hex(auth),
        "token_hash": sha256_hex(hex(token).as_bytes()),
        "retry_hash": sha256_hex(hex(retry).as_bytes()),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn params_redeem_retry_confirm_and_generic_errors() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, Some(2)).unwrap();
    let http = reqwest::Client::new();
    let (id, secret) = ready_bundle(&url, creator.token.as_str()).await;

    let r = http
        .post(format!("{url}/v1/invite-bundles/params"))
        .json(&json!({"id": id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let params: Value = r.json().await.unwrap();
    assert_eq!(params["kdf"]["alg"], "argon2id");
    assert_eq!(params["kdf"]["m"], 65536);
    assert!(params["salt"].as_str().unwrap().len() > 8);

    let fake_a = http
        .post(format!("{url}/v1/invite-bundles/params"))
        .json(&json!({"id": "ffffffffffffffffffffffffffffffff"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let fake_b = http
        .post(format!("{url}/v1/invite-bundles/params"))
        .json(&json!({"id": "ffffffffffffffffffffffffffffffff"}))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(fake_a["salt"], fake_b["salt"]);
    assert_eq!(fake_a["kdf"], fake_b["kdf"]);
    assert_ne!(fake_a["salt"], params["salt"]);

    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&id, &[0x44; 32], &TOKEN_P, &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"], "wrong password");
    assert_eq!(err["message"], "4 tries left");

    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&id, &AUTH_KEY, &TOKEN_P, &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let redeemed: Value = r.json().await.unwrap();
    let vault = redeemed["vault_id"].as_str().unwrap().to_string();
    assert!(store::valid_id(&vault));
    assert_eq!(redeemed["server_secret"], secret);
    assert_eq!(
        redeemed["ciphertext"],
        payload_body(&id)["ciphertext"].as_str().unwrap()
    );

    let token_hex = hex(&TOKEN_P);
    let retry_hex_hash = sha256_hex(hex(&RETRY_R).as_bytes());
    let r = http
        .get(format!("{url}/v1/vaults/{vault}/status"))
        .bearer_auth(&token_hex)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let status: Value = r.json().await.unwrap();
    assert_eq!(status["role"], "owner");
    assert_eq!(status["label"], "Pat laptop");
    assert_eq!(
        store::get_vault_meta(&admin, &vault).unwrap(),
        ("rCamMonitor".into(), "Pat laptop".into())
    );

    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&id, &AUTH_KEY, &TOKEN_P, &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let retry: Value = r.json().await.unwrap();
    assert_eq!(retry["vault_id"], vault);

    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&id, &AUTH_KEY, &[0x55; 32], &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"], "invalid invite");

    let r = http
        .post(format!("{url}/v1/invite-bundles/confirm"))
        .json(&json!({"id": id, "retry_hash": retry_hex_hash}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    let stored: (Option<Vec<u8>>, Option<String>) = admin
        .query_row(
            "SELECT ciphertext, server_secret FROM invite_bundles WHERE id = ?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(stored.0.is_none());
    assert!(stored.1.is_none());

    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            &AUTH_KEY,
            &TOKEN_P,
            &RETRY_R,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"], "invalid invite");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_redeem_creates_one_vault_and_burns_at_five() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, Some(3)).unwrap();
    let (id, _) = ready_bundle(&url, creator.token.as_str()).await;
    let body = redeem_body(&id, &AUTH_KEY, &TOKEN_P, &RETRY_R);
    let url_a = url.clone();
    let url_b = url.clone();
    let body_a = body.clone();
    let body_b = body.clone();
    let (a, b) = tokio::join!(
        async move {
            reqwest::Client::new()
                .post(format!("{url_a}/v1/invite-bundles/redeem"))
                .json(&body_a)
                .send()
                .await
                .unwrap()
        },
        async move {
            reqwest::Client::new()
                .post(format!("{url_b}/v1/invite-bundles/redeem"))
                .json(&body_b)
                .send()
                .await
                .unwrap()
        }
    );
    let statuses = [a.status().as_u16(), b.status().as_u16()];
    assert!(statuses.contains(&200));
    let vaults: i64 = admin
        .query_row("SELECT COUNT(*) FROM creator_vaults", [], |r| r.get(0))
        .unwrap();
    assert_eq!(vaults, 1);

    let (id2, _) = ready_bundle(&url, creator.token.as_str()).await;
    let http = reqwest::Client::new();
    for i in 0..5 {
        let r = http
            .post(format!("{url}/v1/invite-bundles/redeem"))
            .json(&redeem_body(&id2, &[0x99; 32], &TOKEN_P, &RETRY_R))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        let err: Value = r.json().await.unwrap();
        if i < 4 {
            assert_eq!(err["error"], "wrong password");
        } else {
            assert_eq!(err["error"], "invalid invite");
        }
    }
    let state: String = admin
        .query_row(
            "SELECT state FROM invite_bundles WHERE id = ?1",
            [&id2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "burned");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_creator_and_missing_payload_and_quota_at_redeem() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let mut admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, Some(1)).unwrap();
    let http = reqwest::Client::new();

    let r = http
        .post(format!("{url}/v1/invite-bundles"))
        .bearer_auth(creator.token.as_str())
        .json(&json!({"app": "rCamMonitor", "label": "Pat"}))
        .send()
        .await
        .unwrap();
    let created: Value = r.json().await.unwrap();
    let bare = created["id"].as_str().unwrap().to_string();
    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&bare, &AUTH_KEY, &TOKEN_P, &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let attempts: i64 = admin
        .query_row(
            "SELECT attempts FROM invite_bundles WHERE id = ?1",
            [&bare],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(attempts, 0, "missing payload does not consume a try");

    let r = http
        .put(format!("{url}/v1/invite-bundles/payload"))
        .bearer_auth(creator.token.as_str())
        .json(&payload_body(&bare))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    store::revoke_creator_token(&mut admin, &creator.info.id).unwrap();
    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&bare, &AUTH_KEY, &TOKEN_P, &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"], "invalid invite");
    let state: String = admin
        .query_row(
            "SELECT state FROM invite_bundles WHERE id = ?1",
            [&bare],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "revoked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expiry_cleanup_and_no_secrets_in_redeem_logs() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let (id, secret) = ready_bundle(&url, creator.token.as_str()).await;
    admin
        .execute(
            "UPDATE invite_bundles SET expires_at = 1 WHERE id = ?1",
            [&id],
        )
        .unwrap();
    let http = reqwest::Client::new();
    let r = http
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&id, &AUTH_KEY, &TOKEN_P, &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let state: String = admin
        .query_row(
            "SELECT state FROM invite_bundles WHERE id = ?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "expired");

    let src = include_str!("../src/lib.rs");
    for line in src.lines().filter(|l| l.contains("tracing::")) {
        for forbidden in [
            "auth_key",
            "server_secret",
            "ciphertext",
            "retry_hash",
            "token_hash",
            "password",
        ] {
            assert!(
                !line.contains(forbidden),
                "tracing line mentions {forbidden}: {line}"
            );
        }
    }
    let _ = secret;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redeem_rechecks_quota() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, Some(1)).unwrap();
    let (id, _) = ready_bundle(&url, creator.token.as_str()).await;
    admin
        .execute(
            "INSERT INTO creator_vaults (vault_id, creator_id, created_at) VALUES ('extravault1', ?1, 1)",
            [&creator.info.id],
        )
        .unwrap();
    let r = reqwest::Client::new()
        .post(format!("{url}/v1/invite-bundles/redeem"))
        .json(&redeem_body(&id, &AUTH_KEY, &TOKEN_P, &RETRY_R))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let err: Value = r.json().await.unwrap();
    assert_eq!(err["error"], "invalid invite");
    let vaults: i64 = admin
        .query_row(
            "SELECT COUNT(*) FROM vault_tokens WHERE vault_id != 'extravault1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(vaults, 0);
}

#[test]
fn hmac_key_file_is_created_next_to_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    drop(open_db(&db).unwrap());
    let key = rvault_sync_server::bundle::load_or_create_hmac_key(&db).unwrap();
    let path = rvault_sync_server::bundle::hmac_key_path(&db);
    assert!(path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let again = rvault_sync_server::bundle::load_or_create_hmac_key(&db).unwrap();
    assert_eq!(&*key, &*again);
}
