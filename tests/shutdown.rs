//! SIGTERM must finish while a live `/events` stream is open.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TOKEN: &str = "shutdown-token-0123456789";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rvault-sync-server")
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(unix)]
fn sigterm(pid: u32) {
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(status.success(), "kill -TERM {pid} failed");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_exits_quickly_with_an_open_events_stream() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let port = free_port();
    let mut child = Command::new(bin())
        .args([
            "--db",
            db.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port}"),
        ])
        .env("RVAULT_SYNC_TOKEN", TOKEN)
        .env_remove("RVAULT_SYNC_TUNNEL")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start server");

    let url = format!("http://127.0.0.1:{port}");
    let mut healthy = false;
    for _ in 0..100 {
        if reqwest::get(format!("{url}/health")).await.is_ok() {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(healthy, "server did not become healthy");

    let resp = reqwest::Client::new()
        .get(format!("{url}/v1/vaults/vault-a/events"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let mut resp = resp;
    let first = tokio::time::timeout(Duration::from_secs(5), resp.chunk())
        .await
        .expect("ready event")
        .expect("chunk")
        .expect("stream open");
    let text = String::from_utf8_lossy(&first);
    assert!(text.contains("ready"), "{text}");

    let started = Instant::now();
    sigterm(child.id());
    let status = tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("server did not exit within 8s of SIGTERM with /events open");
                }
                Err(e) => panic!("wait: {e}"),
            }
        }
    })
    .await
    .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "shutdown took {:?}",
        started.elapsed()
    );
    assert!(status.success(), "server exit: {status}");

    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while resp.chunk().await.ok().flatten().is_some() {}
    })
    .await;
}
