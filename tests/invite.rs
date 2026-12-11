//! One-step invite codes: a freshly minted invite's vault id + token work
//! immediately over HTTP (push / pull / events), through the library and
//! through the admin CLI run as a separate process.

use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use rvault_sync_server::invite::InvitePayload;
use rvault_sync_server::protocol::{Envelope, PullResponse, PushRequest, PushResponse};
use rvault_sync_server::{open_db, serve, state, store, AuthConfig};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_rvault-sync-server");

async fn start_server(db: &Path) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(
        listener,
        state(open_db(db).unwrap(), AuthConfig::default()),
    ));
    format!("http://{addr}")
}

fn cli(db: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.arg("--db").arg(db).args(args);
    for k in ["DB", "PUBLIC_URL"] {
        for p in ["RVAULT_SYNC_", "RCONTACT_SYNC_", "RVAULTWIKI_SYNC_"] {
            cmd.env_remove(format!("{p}{k}"));
        }
    }
    cmd.output().unwrap()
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

/// Exercise push, pull and events with only what an app learns from the invite.
async fn assert_invite_works(invite: &str, expect_url: &str) {
    let p = InvitePayload::decode(invite).unwrap();
    assert_eq!(p.url, expect_url);
    let http = reqwest::Client::new();
    let base = format!("{}/v1/vaults/{}", p.url, p.vault_id);

    // Open the live stream first, as a second device would.
    let mut events = http
        .get(format!("{base}/events"))
        .bearer_auth(&p.token)
        .send()
        .await
        .unwrap();
    assert_eq!(events.status(), 200);
    assert!(events.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));

    let resp = http
        .post(format!("{base}/push"))
        .bearer_auth(&p.token)
        .json(&PushRequest {
            base_seq: 0,
            envelopes: vec![envelope("rec-1")],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let pushed: PushResponse = resp.json().await.unwrap();
    assert!(pushed.latest_seq >= 1);

    let resp = http
        .get(format!("{base}/pull?since=0"))
        .bearer_auth(&p.token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let pulled: PullResponse = resp.json().await.unwrap();
    assert_eq!(pulled.envelopes.len(), 1);
    assert_eq!(pulled.envelopes[0].envelope.record_id, "rec-1");

    // The push reaches the open stream as an SSE event.
    let mut seen = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !seen.contains("event:") {
            let chunk = events.chunk().await.unwrap().expect("stream ended");
            seen.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("no SSE event after push");

    // …and the token is bound to this vault only, and to a bad token not at all.
    let other = http
        .get(format!("{}/v1/vaults/someone-else/pull?since=0", p.url))
        .bearer_auth(&p.token)
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 401);
    let bad = http
        .get(format!("{base}/pull?since=0"))
        .bearer_auth("wrong-token-0123456789")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn library_invite_authenticates_push_pull_and_events() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;

    // Like the admin TUI / CLI over SSH: a second connection to the same DB.
    let mut admin = open_db(&db).unwrap();
    let (vault_id, token, _id) =
        store::create_invite(&mut admin, Some("rcontact"), Some("Brother")).unwrap();
    let invite = InvitePayload::new(
        &format!("{url}/"),
        &vault_id,
        &token,
        Some("rcontact"),
        Some("Brother"),
    )
    .unwrap()
    .encode();
    assert_invite_works(&invite, &url).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_invite_create_json_and_plain() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let url = start_server(&db).await;

    let out = cli(
        &db,
        &[
            "invite",
            "create",
            "--url",
            &url,
            "--app",
            "rvaultwiki",
            "--label",
            "Brother",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let invite = v["invite"].as_str().unwrap();
    assert!(invite.starts_with("rvault-invite:v1:"));
    assert_eq!(v["app"], "rvaultwiki");
    assert_eq!(v["label"], "Brother");
    assert!(v["token_id"].as_str().unwrap().len() >= 8);
    let p = InvitePayload::decode(invite).unwrap();
    assert_eq!(v["vault_id"], p.vault_id.as_str());
    assert_eq!(v["url"], url.as_str());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(&p.token),
        "token only inside the invite"
    );
    assert_invite_works(invite, &url).await;

    // Tag + token label were recorded.
    let conn = open_db(&db).unwrap();
    assert_eq!(
        store::get_vault_meta(&conn, &p.vault_id).unwrap(),
        ("rvaultwiki".into(), "Brother".into())
    );

    // Plain mode: the invite alone on stdout, guidance on stderr.
    let out = cli(&db, &["invite", "create", "--url", &url]);
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.trim().lines().count(), 1);
    let p2 = InvitePayload::decode(stdout.trim()).unwrap();
    assert_ne!(p2.vault_id, p.vault_id);
    assert_eq!((p2.app, p2.label), (None, None));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("private channel"), "{stderr}");
    assert!(!stderr.contains(&p2.token), "token only on stdout");
}

#[test]
fn cli_url_from_env_and_clear_errors() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    drop(open_db(&db).unwrap());

    // No URL anywhere: clear error, nothing minted.
    let out = cli(&db, &["invite", "create"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--url") && err.contains("RVAULT_SYNC_PUBLIC_URL"),
        "{err}"
    );
    // Bad URL: refused before anything is minted.
    for bad in ["http://sync.example.com", "sync.example.com"] {
        let out = cli(&db, &["invite", "create", "--url", bad]);
        assert!(!out.status.success(), "{bad}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("https://"));
    }
    // Bad app tag: refused, no stray token.
    let out = cli(
        &db,
        &[
            "invite",
            "create",
            "--url",
            "https://s.example",
            "--app",
            "bad app!",
        ],
    );
    assert!(!out.status.success());
    assert_eq!(
        store::active_token_count(&open_db(&db).unwrap()).unwrap(),
        0
    );

    // RVAULT_SYNC_PUBLIC_URL (and the legacy prefix) supply the URL.
    for var in ["RVAULT_SYNC_PUBLIC_URL", "RCONTACT_SYNC_PUBLIC_URL"] {
        let mut cmd = Command::new(BIN);
        cmd.arg("--db").arg(&db).args(["invite", "create"]);
        for p in ["RVAULT_SYNC_", "RCONTACT_SYNC_", "RVAULTWIKI_SYNC_"] {
            cmd.env_remove(format!("{p}PUBLIC_URL"));
        }
        cmd.env(var, "https://sync.example.com/");
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{var}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let p = InvitePayload::decode(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
        assert_eq!(p.url, "https://sync.example.com", "{var}");
    }
}
