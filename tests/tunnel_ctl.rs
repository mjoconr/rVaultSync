//! `tunnel on` / `tunnel off` against a throwaway settings file.
//! These never restart a real service and never contact a relay.

use std::fs;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rvault-sync-server")
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("run rvault-sync-server");
    (
        out.status.code().unwrap_or(1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn tunnel_on_and_off_edit_the_settings_file() {
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join("sync.env");
    fs::write(
        &env,
        "# keep this comment\nRVAULT_SYNC_BIND=127.0.0.1:8787\nRVAULT_SYNC_PUBLIC_URL=https://sync.example.com\n",
    )
    .unwrap();
    let env_s = env.to_str().unwrap();

    let (code, _, err) = run(&["tunnel", "on", "--env-file", env_s, "--no-restart"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("set to on"), "{err}");
    let after_on = fs::read_to_string(&env).unwrap();
    assert!(after_on.contains("# keep this comment"));
    assert!(after_on.contains("RVAULT_SYNC_BIND=127.0.0.1:8787"));
    assert!(after_on.contains("RVAULT_SYNC_PUBLIC_URL=https://sync.example.com"));
    assert!(after_on.contains("RVAULT_SYNC_TUNNEL=1"));

    let (code, _, err) = run(&["tunnel", "on", "--env-file", env_s, "--no-restart"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fs::read_to_string(&env).unwrap(), after_on);

    let (code, _, err) = run(&["tunnel", "off", "--env-file", env_s, "--no-restart"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("set to off"), "{err}");
    assert!(err.contains("same address"), "{err}");
    let after_off = fs::read_to_string(&env).unwrap();
    assert!(after_off.contains("RVAULT_SYNC_TUNNEL=0"));
    assert!(after_off.contains("# keep this comment"));
    assert!(after_off.contains("RVAULT_SYNC_BIND=127.0.0.1:8787"));
}

#[test]
fn tunnel_on_help_shows_an_example() {
    let (code, out, err) = run(&["tunnel", "on", "--help"]);
    assert_eq!(code, 0, "{err}");
    let text = format!("{out}{err}");
    assert!(text.contains("sudo rvault-sync-server tunnel on"), "{text}");
    let (code, out, err) = run(&["tunnel", "off", "--help"]);
    assert_eq!(code, 0, "{err}");
    let text = format!("{out}{err}");
    assert!(
        text.contains("sudo rvault-sync-server tunnel off"),
        "{text}"
    );
}

#[cfg(unix)]
#[test]
fn tunnel_on_without_permission_asks_for_sudo() {
    if current_euid() == 0 {
        return;
    }
    let before = fs::read_to_string("/etc/rvault-sync/sync.env").ok();
    let (code, _, err) = run(&["tunnel", "on"]);
    assert_ne!(code, 0, "expected a permission failure, got success: {err}");
    assert!(
        err.contains("sudo"),
        "permission error should mention sudo: {err}"
    );
    let after = fs::read_to_string("/etc/rvault-sync/sync.env").ok();
    assert_eq!(before, after);
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

fn write_demo_identity(dir: &std::path::Path) {
    let profile = dir.join("rvault-sync");
    fs::create_dir_all(&profile).unwrap();
    fs::write(dir.join("route"), "sync\n").unwrap();
    fs::write(dir.join("public-url"), "https://sync.abcd.example.com\n").unwrap();
    fs::write(
        profile.join("tunnel.json"),
        r#"{"id":"abcd","hostname":"abcd.example.com"}"#,
    )
    .unwrap();
}

#[test]
fn tunnel_status_never_on_is_calm_and_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let env = dir.path().join("sync.env");
    let identity = dir.path().join("opentunnel");
    fs::write(&env, "RVAULT_SYNC_TUNNEL=0\n").unwrap();

    let (code, out, err) = run(&[
        "--db",
        db.to_str().unwrap(),
        "--tunnel-dir",
        identity.to_str().unwrap(),
        "tunnel",
        "status",
        "--env-file",
        env.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("The tunnel is off. It has never been turned on on this server."),
        "{out}{err}"
    );
    assert!(
        out.contains("sudo rvault-sync-server tunnel on"),
        "{out}{err}"
    );
    assert!(!err.contains("error:"), "{err}");
    assert!(!out.contains("no tunnel identity"), "{out}");
}

#[test]
fn tunnel_status_reports_off_with_saved_address() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let env = dir.path().join("sync.env");
    let identity = dir.path().join("opentunnel");
    fs::write(&env, "RVAULT_SYNC_TUNNEL=0\n").unwrap();
    write_demo_identity(&identity);

    let (code, out, err) = run(&[
        "--db",
        db.to_str().unwrap(),
        "--tunnel-dir",
        identity.to_str().unwrap(),
        "tunnel",
        "status",
        "--env-file",
        env.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out.trim(),
        "The tunnel is off (saved address: https://sync.abcd.example.com)"
    );
}

#[test]
fn tunnel_status_on_prints_url_and_json_state() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let env = dir.path().join("sync.env");
    let identity = dir.path().join("opentunnel");
    fs::write(&env, "RVAULT_SYNC_TUNNEL=1\n").unwrap();
    write_demo_identity(&identity);

    let (code, out, err) = run(&[
        "--db",
        db.to_str().unwrap(),
        "--tunnel-dir",
        identity.to_str().unwrap(),
        "tunnel",
        "status",
        "--env-file",
        env.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("https://sync.abcd.example.com\n"),
        "{out}{err}"
    );
    assert!(err.contains("The tunnel is on."), "{err}");

    let (code, out, err) = run(&[
        "--db",
        db.to_str().unwrap(),
        "--tunnel-dir",
        identity.to_str().unwrap(),
        "tunnel",
        "status",
        "--env-file",
        env.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["state"], "on");
    assert_eq!(v["enabled"], true);
    assert_eq!(v["url"], "https://sync.abcd.example.com");

    fs::write(&env, "RVAULT_SYNC_TUNNEL=0\n").unwrap();
    let (code, out, err) = run(&[
        "--db",
        db.to_str().unwrap(),
        "--tunnel-dir",
        identity.to_str().unwrap(),
        "tunnel",
        "status",
        "--env-file",
        env.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["state"], "off");
    assert_eq!(v["enabled"], false);
    assert_eq!(v["url"], "https://sync.abcd.example.com");
}

#[test]
fn tunnel_status_json_never_on() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("sync.sqlite");
    let env = dir.path().join("sync.env");
    fs::write(&env, "").unwrap();
    let (code, out, err) = run(&[
        "--db",
        db.to_str().unwrap(),
        "--tunnel-dir",
        dir.path().join("opentunnel").to_str().unwrap(),
        "tunnel",
        "status",
        "--env-file",
        env.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["state"], "never");
    assert_eq!(v["enabled"], false);
    assert!(v["url"].is_null());
}
