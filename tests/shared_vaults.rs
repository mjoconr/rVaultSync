//! Creator tokens, client-side vault provisioning, owner vs member roles,
//! member invites, and cross-vault isolation.

use std::path::Path;
use std::process::{Command, Output};

use rvault_sync_server::protocol::{
    CreateInviteResponse, CreateVaultResponse, Envelope, ListInvitesResponse, ListTokensResponse,
    PullResponse, PushRequest, PushResponse, RedeemInviteResponse,
};
use rvault_sync_server::{open_db, serve, state, store, AuthConfig};
use serde_json::json;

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

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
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

async fn pull_status(url: &str, vault: &str, token: &str) -> u16 {
    reqwest::Client::new()
        .get(format!("{url}/v1/vaults/{vault}/pull?since=0"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn create_vault(
    url: &str,
    token: &str,
    body: serde_json::Value,
) -> (u16, Option<CreateVaultResponse>) {
    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let parsed = if status == 201 {
        Some(r.json().await.unwrap())
    } else {
        None
    };
    (status, parsed)
}

#[test]
fn cli_issues_lists_and_revokes_creator_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    drop(open_db(&db).unwrap());

    let o = cli(
        &db,
        &[
            "creator-token",
            "create",
            "--label",
            "Alice iPhone",
            "--max-vaults",
            "3",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let token = stdout(&o).trim().to_string();
    assert_eq!(token.len(), 64);
    assert!(stderr(&o).contains("cannot be shown again"));

    let o = cli(&db, &["creator-token", "list"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let list = stdout(&o);
    assert!(list.contains("Alice iPhone") && list.contains("ACTIVE"));
    assert!(list.contains("0/3"));
    assert!(!list.contains(&token), "list must never print the secret");
    let token_id = list
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .unwrap()
        .to_string();
    assert_eq!(token_id.len(), 16);

    let conn = open_db(&db).unwrap();
    let stored: String = conn
        .query_row("SELECT token_hash FROM creator_tokens", [], |r| r.get(0))
        .unwrap();
    assert_ne!(stored, token);
    drop(conn);

    let o = cli(&db, &["creator-token", "revoke", &token_id]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = cli(&db, &["creator-token", "list"]);
    assert!(stdout(&o).contains("REVOKED"));
    assert!(!cli(&db, &["creator-token", "revoke", &token_id])
        .status
        .success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creator_provisions_vault_members_cannot_create() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let mut admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "trusted device", None, None).unwrap();

    let (st, created) = create_vault(&url, &creator.token, json!({"label": "Alice laptop"})).await;
    assert_eq!(st, 201);
    let created = created.unwrap();
    assert_eq!(created.role, "owner");
    assert_eq!(created.label, "Alice laptop");
    assert!(store::valid_id(&created.vault_id));
    assert_eq!(created.token.len(), 64);
    assert_eq!(
        pull_status(&url, &created.vault_id, &created.token).await,
        200
    );

    // Client-supplied vault id.
    let (st, second) = create_vault(
        &url,
        &creator.token,
        json!({"vault_id": VAULT_A, "label": "Company Vault"}),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(second.unwrap().vault_id, VAULT_A);

    // Same id again is a conflict.
    let (st, _) = create_vault(&url, &creator.token, json!({"vault_id": VAULT_A})).await;
    assert_eq!(st, 409);

    // Owner and member vault tokens cannot create vaults.
    let (st, _) = create_vault(&url, &created.token, json!({})).await;
    assert_eq!(st, 403);
    let member = store::mint_member_token(&admin, &created.vault_id, "Bob").unwrap();
    let (st, _) = create_vault(&url, &member.token, json!({})).await;
    assert_eq!(st, 403);
    let (st, _) = create_vault(&url, "not-a-real-token-0123456789", json!({})).await;
    assert_eq!(st, 401);
    let (st, _) = create_vault(&url, "", json!({})).await;
    assert_eq!(st, 401);

    store::revoke_creator_token(&mut admin, &creator.info.id).unwrap();
    let (st, _) = create_vault(&url, &creator.token, json!({})).await;
    assert_eq!(st, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_mints_invite_member_redeems_and_syncs() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let (_, created) = create_vault(&url, &creator.token, json!({"vault_id": VAULT_A})).await;
    let owner = created.unwrap();
    let http = reqwest::Client::new();

    let r = http
        .post(format!("{url}/v1/vaults/{VAULT_A}/invites"))
        .bearer_auth(&owner.token)
        .json(&json!({"label": "Bob"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let invite: CreateInviteResponse = r.json().await.unwrap();
    assert!(invite.code.starts_with("rvault-join:v1:"));
    assert_eq!(invite.vault_id, VAULT_A);

    let r = http
        .post(format!("{url}/v1/invites/redeem"))
        .json(&json!({"code": invite.code, "label": "Bob phone"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let member: RedeemInviteResponse = r.json().await.unwrap();
    assert_eq!(member.vault_id, VAULT_A);
    assert_eq!(member.role, "member");
    assert_eq!(member.label, "Bob phone");

    // One-time: second redeem fails.
    let r = http
        .post(format!("{url}/v1/invites/redeem"))
        .json(&json!({"code": invite.code}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Member can sync blobs on that vault.
    let r = http
        .post(format!("{url}/v1/vaults/{VAULT_A}/push"))
        .bearer_auth(&member.token)
        .json(&PushRequest {
            base_seq: 0,
            envelopes: vec![envelope("rec-1")],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let pushed: PushResponse = r.json().await.unwrap();
    assert_eq!(pushed.accepted, 1);
    let r = http
        .get(format!("{url}/v1/vaults/{VAULT_A}/pull?since=0"))
        .bearer_auth(&member.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let pulled: PullResponse = r.json().await.unwrap();
    assert_eq!(pulled.envelopes.len(), 1);

    // Member cannot mint, list, or revoke.
    for (method, path) in [
        ("POST", format!("/v1/vaults/{VAULT_A}/invites")),
        ("GET", format!("/v1/vaults/{VAULT_A}/invites")),
        ("POST", format!("/v1/vaults/{VAULT_A}/tokens")),
        ("GET", format!("/v1/vaults/{VAULT_A}/tokens")),
        (
            "POST",
            format!("/v1/vaults/{VAULT_A}/tokens/{}/revoke", member.token_id),
        ),
    ] {
        let req = if method == "GET" {
            http.get(format!("{url}{path}"))
        } else {
            http.post(format!("{url}{path}")).json(&json!({}))
        };
        let r = req.bearer_auth(&member.token).send().await.unwrap();
        assert_eq!(r.status(), 403, "{method} {path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_of_vault_a_cannot_administer_vault_b() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let (_, a) = create_vault(&url, &creator.token, json!({"vault_id": VAULT_A})).await;
    let (_, b) = create_vault(&url, &creator.token, json!({"vault_id": VAULT_B})).await;
    let owner_a = a.unwrap();
    let owner_b = b.unwrap();
    let http = reqwest::Client::new();

    for path in [
        format!("/v1/vaults/{VAULT_B}/tokens"),
        format!("/v1/vaults/{VAULT_B}/invites"),
    ] {
        let r = http
            .get(format!("{url}{path}"))
            .bearer_auth(&owner_a.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "GET {path}");
        let r = http
            .post(format!("{url}{path}"))
            .bearer_auth(&owner_a.token)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "POST {path}");
    }

    let member_b = store::mint_member_token(&admin, VAULT_B, "Bob").unwrap();
    let r = http
        .post(format!(
            "{url}/v1/vaults/{VAULT_B}/tokens/{}/revoke",
            member_b.info.id
        ))
        .bearer_auth(&owner_a.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    // Vault B member still syncs; isolation did not revoke them.
    assert_eq!(pull_status(&url, VAULT_B, &member_b.token).await, 200);
    assert_eq!(pull_status(&url, VAULT_B, &owner_b.token).await, 200);
    assert_eq!(pull_status(&url, VAULT_A, &owner_a.token).await, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_revoke_cuts_member_sync_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;
    let admin = open_db(&db).unwrap();
    let creator = store::create_creator_token(&admin, "", None, None).unwrap();
    let (_, created) = create_vault(&url, &creator.token, json!({"vault_id": VAULT_A})).await;
    let owner = created.unwrap();
    let http = reqwest::Client::new();

    let r = http
        .post(format!("{url}/v1/vaults/{VAULT_A}/tokens"))
        .bearer_auth(&owner.token)
        .json(&json!({"label": "Bob"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let member: rvault_sync_server::protocol::MintMemberResponse = r.json().await.unwrap();
    assert_eq!(member.role, "member");
    assert_eq!(pull_status(&url, VAULT_A, &member.token).await, 200);

    let r = http
        .get(format!("{url}/v1/vaults/{VAULT_A}/tokens"))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let listed: ListTokensResponse = r.json().await.unwrap();
    assert!(listed
        .tokens
        .iter()
        .any(|t| t.id == member.token_id && t.role == "member"));
    let body = serde_json::to_string(&listed).unwrap();
    assert!(
        !body.contains(&member.token),
        "list must not include secrets"
    );

    let r = http
        .post(format!(
            "{url}/v1/vaults/{VAULT_A}/tokens/{}/revoke",
            member.token_id
        ))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(pull_status(&url, VAULT_A, &member.token).await, 403);
    assert_eq!(pull_status(&url, VAULT_A, &owner.token).await, 200);

    // Owner cannot revoke their own owner token through the member path.
    let r = http
        .post(format!(
            "{url}/v1/vaults/{VAULT_A}/tokens/{}/revoke",
            owner.token_id
        ))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(pull_status(&url, VAULT_A, &owner.token).await, 200);

    // Unredeemed invite can be revoked and then cannot be redeemed.
    let r = http
        .post(format!("{url}/v1/vaults/{VAULT_A}/invites"))
        .bearer_auth(&owner.token)
        .json(&json!({"label": "Carol"}))
        .send()
        .await
        .unwrap();
    let invite: CreateInviteResponse = r.json().await.unwrap();
    let r = http
        .get(format!("{url}/v1/vaults/{VAULT_A}/invites"))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    let invites: ListInvitesResponse = r.json().await.unwrap();
    assert!(invites.invites.iter().any(|i| i.id == invite.invite_id));
    let r = http
        .post(format!(
            "{url}/v1/vaults/{VAULT_A}/invites/{}/revoke",
            invite.invite_id
        ))
        .bearer_auth(&owner.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = http
        .post(format!("{url}/v1/invites/redeem"))
        .json(&json!({"code": invite.code}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_migration_database_opens_and_legacy_tokens_sync() {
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
    assert_eq!(pull_status(&url, VAULT_A, token).await, 200);
    let conn = open_db(&db).unwrap();
    let info = store::get_token(&conn, "00112233aabbccdd")
        .unwrap()
        .unwrap();
    assert_eq!(info.role, store::TokenRole::Owner);
    // Migrated owner can mint a member invite over HTTP.
    let r = reqwest::Client::new()
        .post(format!("{url}/v1/vaults/{VAULT_A}/invites"))
        .bearer_auth(token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
}
