//! Per-vault DB tokens: live HTTP auth changes without restart, env-var
//! fallback, and the admin CLI driven as a separate process (like SSH).

use std::path::Path;
use std::process::{Command, Output};

use rvault_sync_server::{open_db, serve, state, store, AuthConfig};

const BIN: &str = env!("CARGO_BIN_EXE_rvault-sync-server");
const VAULT_A: &str = "3f2b6c1e-0000-4000-8000-00000000000a";
const ENV_KEYS: &[&str] = &["DB", "TOKEN", "TOKENS", "TOKEN_FILE"];
const VAULT_B: &str = "3f2b6c1e-0000-4000-8000-00000000000b";

async fn start_server(db: &Path, auth: AuthConfig) -> String {
    let conn = open_db(db).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, state(conn, auth)));
    format!("http://{addr}")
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

fn cli(db: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.arg("--db").arg(db).args(args);
    for k in ENV_KEYS {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn db_tokens_apply_live_and_are_vault_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    // No env tokens at all: DB tokens only.
    let url = start_server(&db, AuthConfig::default()).await;
    // A second connection, like `rvault-sync-server token …` over SSH.
    let mut admin = open_db(&db).unwrap();

    let a = store::create_token(&admin, VAULT_A, "Laptop").unwrap();
    assert_eq!(pull_status(&url, VAULT_A, &a.token).await, 200);
    assert_eq!(
        pull_status(&url, VAULT_B, &a.token).await,
        401,
        "vault isolation"
    );
    assert_eq!(
        pull_status(&url, VAULT_A, "wrong-token-0123456789").await,
        401
    );
    assert_eq!(pull_status(&url, VAULT_A, "").await, 401);
    let info = store::get_token(&admin, &a.info.id).unwrap().unwrap();
    assert!(info.last_used_at.is_some(), "last_used_at recorded");

    let b = store::create_token(&admin, VAULT_B, "").unwrap();
    assert_eq!(pull_status(&url, VAULT_B, &b.token).await, 200);
    assert_eq!(pull_status(&url, VAULT_A, &b.token).await, 401);

    // Revoke: rejected on the very next request, no restart.
    store::revoke_token(&admin, &b.info.id).unwrap();
    assert_eq!(pull_status(&url, VAULT_B, &b.token).await, 401);

    // Rotate: old dead, new live, immediately.
    let (rotated, n) = store::rotate_token(&mut admin, VAULT_A, None).unwrap();
    assert_eq!(n, 1);
    assert_eq!(pull_status(&url, VAULT_A, &a.token).await, 401);
    assert_eq!(pull_status(&url, VAULT_A, &rotated.token).await, 200);

    // Deleting the vault removes its tokens too.
    store::delete_vault(&mut admin, VAULT_A).unwrap();
    assert_eq!(pull_status(&url, VAULT_A, &rotated.token).await, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn env_tokens_still_work_alongside_db_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let auth = AuthConfig::default()
        .parse_vault_tokens(&format!("{VAULT_A}=env-vault-a-token-0123456789"))
        .unwrap()
        .with_global_token("env-global-token-0123456789");
    let url = start_server(&db, auth).await;
    let admin = open_db(&db).unwrap();
    let t = store::create_token(&admin, VAULT_B, "").unwrap();

    assert_eq!(
        pull_status(&url, VAULT_A, "env-vault-a-token-0123456789").await,
        200
    );
    assert_eq!(
        pull_status(&url, VAULT_B, "env-vault-a-token-0123456789").await,
        401
    );
    assert_eq!(
        pull_status(&url, VAULT_A, "env-global-token-0123456789").await,
        200
    );
    assert_eq!(
        pull_status(&url, VAULT_B, "env-global-token-0123456789").await,
        200
    );
    assert_eq!(pull_status(&url, VAULT_B, &t.token).await, 200);
    assert_eq!(pull_status(&url, VAULT_A, &t.token).await, 401);
}

#[test]
fn version_output_is_unchanged_for_the_updater() {
    let o = Command::new(BIN).arg("--version").output().unwrap();
    assert!(o.status.success());
    assert_eq!(
        stdout(&o).trim(),
        format!("rvault-sync-server {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn admin_commands_refuse_to_create_a_new_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("typo.sqlite");
    for args in [
        &["vault", "list"][..],
        &["token", "list"],
        &["token", "create", VAULT_A],
        &["admin"],
        &["tui"],
        &["vault", "tag", VAULT_A, "--app", "rContact"],
        &["creator-token", "list"],
        &["creator-token", "create"],
    ] {
        let o = cli(&db, args);
        assert!(!o.status.success(), "{args:?}");
        assert!(stderr(&o).contains("not found"), "{}", stderr(&o));
    }
    assert!(!db.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_manages_tokens_for_a_running_server() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db, AuthConfig::default()).await;

    // token create: stdout is exactly the token.
    let o = cli(
        &db,
        &["token", "create", VAULT_A, "--label", "Company Laptop"],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let token = stdout(&o).trim().to_string();
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(stderr(&o).contains("cannot be shown again"));
    assert_eq!(pull_status(&url, VAULT_A, &token).await, 200);
    assert_eq!(pull_status(&url, VAULT_B, &token).await, 401);

    // Invalid vault ids are rejected.
    let o = cli(&db, &["token", "create", "../etc"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("invalid vault id"));

    // token list shows metadata, never the token.
    let o = cli(&db, &["token", "list", "--vault", VAULT_A]);
    assert!(o.status.success());
    let list = stdout(&o);
    assert!(list.contains("Company Laptop") && list.contains("ACTIVE"));
    assert!(!list.contains(&token));
    let token_id = list
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .unwrap()
        .to_string();
    assert_eq!(token_id.len(), 16);

    // vault list includes a token-only vault (pre-first-sync).
    let o = cli(&db, &["vault", "list"]);
    assert!(stdout(&o).contains(VAULT_A), "{}", stdout(&o));
    for col in ["VAULT_ID", "APP", "ENVELOPES", "SIZE", "TOKENS", "NOTE"] {
        assert!(stdout(&o).contains(col), "missing column {col}");
    }

    // token create --app / --note tags the vault; vault tag edits it.
    let o = cli(
        &db,
        &[
            "token",
            "create",
            VAULT_B,
            "--label",
            "Desktop",
            "--app",
            "rVaultWiki",
            "--note",
            "Work wiki",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let row = |db: &Path, v: &str| {
        stdout(&cli(db, &["vault", "list"]))
            .lines()
            .find(|l| l.starts_with(v))
            .unwrap()
            .to_string()
    };
    let b = row(&db, VAULT_B);
    assert!(b.contains("rVaultWiki") && b.contains("Work wiki"), "{b}");
    let o = cli(
        &db,
        &[
            "vault", "tag", VAULT_A, "--app", "rContact", "--note", "Family",
        ],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(row(&db, VAULT_A).contains("rContact"));
    assert!(row(&db, VAULT_A).contains("Family"));
    let o = cli(&db, &["vault", "set-meta", VAULT_A, "--note", ""]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!row(&db, VAULT_A).contains("Family"));
    assert!(
        row(&db, VAULT_A).contains("rContact"),
        "--note alone keeps app"
    );
    assert!(!cli(&db, &["vault", "tag", VAULT_A]).status.success());
    // A bad app tag is rejected before any token is issued.
    let before = stdout(&cli(&db, &["token", "list"])).lines().count();
    let o = cli(&db, &["token", "create", VAULT_A, "--app", "bad app"]);
    assert!(!o.status.success());
    assert!(stdout(&o).is_empty(), "no token printed");
    assert_eq!(
        stdout(&cli(&db, &["token", "list"])).lines().count(),
        before
    );

    // token rotate: old token dead, new one live — no restart.
    let o = cli(&db, &["token", "rotate", VAULT_A]);
    assert!(o.status.success(), "{}", stderr(&o));
    let rotated = stdout(&o).trim().to_string();
    assert_ne!(rotated, token);
    assert_eq!(pull_status(&url, VAULT_A, &token).await, 401);
    assert_eq!(pull_status(&url, VAULT_A, &rotated).await, 200);
    let o = cli(&db, &["token", "list"]);
    assert!(stdout(&o).contains("REVOKED"));

    // token revoke
    let new_id = stdout(&cli(&db, &["token", "list", "--vault", VAULT_A]))
        .lines()
        .find(|l| l.contains("ACTIVE"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap()
        .to_string();
    let o = cli(&db, &["token", "revoke", &new_id]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(pull_status(&url, VAULT_A, &rotated).await, 401);
    assert!(!cli(&db, &["token", "revoke", &new_id]).status.success());
    assert!(!cli(&db, &["token", "revoke", "doesnotexist"])
        .status
        .success());

    // vault delete needs --yes
    let o = cli(&db, &["vault", "delete", VAULT_A]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--yes"));
    let o = cli(&db, &["vault", "delete", VAULT_A, "--yes"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!stdout(&cli(&db, &["vault", "list"])).contains(VAULT_A));
    assert!(!cli(&db, &["vault", "delete", VAULT_A, "--yes"])
        .status
        .success());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "db stays 0600 after admin writes");
    }
}
