//! Service settings file helpers used by `tunnel on` / `tunnel off`.
//!
//! The Linux systemd unit reads `/etc/rvault-sync/sync.env`. The macOS
//! installer reads `~/Library/Application Support/rvault-sync/sync.env`.
//! Edits keep every other line and comment, write atomically, and restore
//! the original owner and permissions.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Environment variable that turns the reverse tunnel on or off.
pub const TUNNEL_KEY: &str = "RVAULT_SYNC_TUNNEL";

/// Linux settings file installed with the systemd unit.
pub const LINUX_ENV_FILE: &str = "/etc/rvault-sync/sync.env";

/// systemd unit name from `deploy/systemd/rvault-sync-server.service`.
pub const SYSTEMD_UNIT: &str = "rvault-sync-server";

/// launchd label from `deploy/macos/install.sh`.
pub const LAUNCHD_LABEL: &str = "io.github.mjoconr.rvault-sync-server";

/// Default settings file for this platform, matching the deploy scripts.
pub fn default_env_file() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        macos_env_file()
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from(LINUX_ENV_FILE)
    }
}

/// macOS settings file written by `deploy/macos/install.sh`.
pub fn macos_env_file() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join("Library/Application Support/rvault-sync/sync.env")
}

/// Set `key=value` in an env-file body.
///
/// Uncommented assignments of `key` are updated in place. Comments, blank
/// lines and every other key stay as they are. If the key is missing, a new
/// `key=value` line is appended. Running this twice with the same value is a
/// no-op on the second call.
pub fn set_env_assignment(contents: &str, key: &str, value: &str) -> String {
    let mut found = false;
    let mut out = String::new();
    for line in contents.lines() {
        if let Some(rewritten) = rewrite_assignment(line, key, value) {
            out.push_str(&rewritten);
            found = true;
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    if !found {
        out.push_str(key);
        out.push('=');
        out.push_str(value);
        out.push('\n');
    }
    out
}

/// Last uncommented value of `key`, with optional `export` and quotes stripped.
pub fn env_assignment_value(contents: &str, key: &str) -> Option<String> {
    let mut found = None;
    for line in contents.lines() {
        if let Some(value) = assignment_value(line, key) {
            found = Some(value);
        }
    }
    found
}

fn rewrite_assignment(line: &str, key: &str, value: &str) -> Option<String> {
    assignment_value(line, key)?;
    let indent_len = line.len() - line.trim_start().len();
    let indent = &line[..indent_len];
    let trimmed = line.trim_start();
    let export = trimmed.starts_with("export ");
    let mut rewritten = String::from(indent);
    if export {
        rewritten.push_str("export ");
    }
    rewritten.push_str(key);
    rewritten.push('=');
    rewritten.push_str(value);
    Some(rewritten)
}

fn assignment_value(line: &str, key: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let trimmed = trimmed
        .strip_prefix("export ")
        .unwrap_or(trimmed)
        .trim_start();
    let rest = trimmed.strip_prefix(key)?.strip_prefix('=')?;
    Some(
        rest.trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string(),
    )
}

/// True when this process can replace `path` (or create it in its directory).
pub fn can_edit_env_file(path: &Path) -> bool {
    if path.exists() {
        if OpenOptions::new().append(true).open(path).is_err() {
            return false;
        }
        parent_writable(path)
    } else {
        match path.parent() {
            Some(dir) if dir.as_os_str().is_empty() => dir_writable(Path::new(".")),
            Some(dir) => dir.is_dir() && dir_writable(dir),
            None => false,
        }
    }
}

fn parent_writable(path: &Path) -> bool {
    match path.parent() {
        Some(dir) if dir.as_os_str().is_empty() => dir_writable(Path::new(".")),
        Some(dir) => dir_writable(dir),
        None => false,
    }
}

fn dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".rvault-sync-write-{}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Write `contents` to `path` without leaving a partial file.
///
/// The temporary file is created next to `path`, flushed, then renamed over
/// the original. Existing owner and permission bits are copied onto the new
/// file. A newly created settings file is `0600`.
pub fn write_env_file_atomic(path: &Path, contents: &str) -> io::Result<()> {
    let meta = fs::metadata(path).ok();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sync.env"),
        std::process::id()
    ));
    let write_result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mode = meta
                .as_ref()
                .map(|m| {
                    use std::os::unix::fs::PermissionsExt;
                    m.permissions().mode() & 0o777
                })
                .unwrap_or(0o600);
            options.mode(mode);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if let Some(meta) = &meta {
            fs::set_permissions(&tmp, meta.permissions())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
            }
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
            }
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

/// Read the settings file, treating a missing file as empty.
pub fn read_env_file(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_missing_tunnel_line() {
        let out = set_env_assignment(
            "# settings\nRVAULT_SYNC_BIND=127.0.0.1:8787\n",
            TUNNEL_KEY,
            "1",
        );
        assert_eq!(
            out,
            "# settings\nRVAULT_SYNC_BIND=127.0.0.1:8787\nRVAULT_SYNC_TUNNEL=1\n"
        );
    }

    #[test]
    fn changes_existing_tunnel_value() {
        let src = "RVAULT_SYNC_TUNNEL=0\nRVAULT_SYNC_BIND=127.0.0.1:8787\n";
        let on = set_env_assignment(src, TUNNEL_KEY, "1");
        assert_eq!(
            on,
            "RVAULT_SYNC_TUNNEL=1\nRVAULT_SYNC_BIND=127.0.0.1:8787\n"
        );
        let off = set_env_assignment(&on, TUNNEL_KEY, "0");
        assert_eq!(
            off,
            "RVAULT_SYNC_TUNNEL=0\nRVAULT_SYNC_BIND=127.0.0.1:8787\n"
        );
    }

    #[test]
    fn preserves_comments_and_other_keys() {
        let src = "\
# Optional reverse tunnel (off by default):\n\
# RVAULT_SYNC_TUNNEL=1\n\
RVAULT_SYNC_DB=/var/lib/rvault-sync/sync.sqlite\n\
RVAULT_SYNC_TUNNEL=0\n\
RVAULT_SYNC_PUBLIC_URL=https://sync.example.com\n\
\n\
# RVAULT_SYNC_TUNNEL_ROUTE=sync\n";
        let out = set_env_assignment(src, TUNNEL_KEY, "1");
        assert_eq!(
            out,
            "\
# Optional reverse tunnel (off by default):\n\
# RVAULT_SYNC_TUNNEL=1\n\
RVAULT_SYNC_DB=/var/lib/rvault-sync/sync.sqlite\n\
RVAULT_SYNC_TUNNEL=1\n\
RVAULT_SYNC_PUBLIC_URL=https://sync.example.com\n\
\n\
# RVAULT_SYNC_TUNNEL_ROUTE=sync\n"
        );
        assert!(out.contains("# RVAULT_SYNC_TUNNEL=1"));
        assert_eq!(
            env_assignment_value(&out, "RVAULT_SYNC_PUBLIC_URL").as_deref(),
            Some("https://sync.example.com")
        );
    }

    #[test]
    fn set_is_idempotent() {
        let src = "# keep\nRVAULT_SYNC_TUNNEL=1\nRVAULT_SYNC_BIND=127.0.0.1:8787\n";
        let once = set_env_assignment(src, TUNNEL_KEY, "1");
        let twice = set_env_assignment(&once, TUNNEL_KEY, "1");
        assert_eq!(once, src);
        assert_eq!(twice, once);
        let off_once = set_env_assignment(src, TUNNEL_KEY, "0");
        let off_twice = set_env_assignment(&off_once, TUNNEL_KEY, "0");
        assert_eq!(off_twice, off_once);
    }

    #[test]
    fn commented_line_is_not_treated_as_the_setting() {
        let src = "# RVAULT_SYNC_TUNNEL=1\nRVAULT_SYNC_BIND=127.0.0.1:8787\n";
        let out = set_env_assignment(src, TUNNEL_KEY, "1");
        assert_eq!(
            out,
            "# RVAULT_SYNC_TUNNEL=1\nRVAULT_SYNC_BIND=127.0.0.1:8787\nRVAULT_SYNC_TUNNEL=1\n"
        );
    }

    #[test]
    fn export_prefix_and_quotes_are_recognised() {
        let src = "export RVAULT_SYNC_TUNNEL=\"0\"\n";
        let out = set_env_assignment(src, TUNNEL_KEY, "1");
        assert_eq!(out, "export RVAULT_SYNC_TUNNEL=1\n");
        assert_eq!(
            env_assignment_value("RVAULT_SYNC_TUNNEL='1'\n", TUNNEL_KEY).as_deref(),
            Some("1")
        );
    }

    #[test]
    fn does_not_touch_similar_keys() {
        let src = "RVAULT_SYNC_TUNNEL_API=https://tunnel.example.com\n";
        let out = set_env_assignment(src, TUNNEL_KEY, "1");
        assert_eq!(
            out,
            "RVAULT_SYNC_TUNNEL_API=https://tunnel.example.com\nRVAULT_SYNC_TUNNEL=1\n"
        );
    }

    #[test]
    fn empty_file_gets_the_new_line() {
        assert_eq!(
            set_env_assignment("", TUNNEL_KEY, "1"),
            "RVAULT_SYNC_TUNNEL=1\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_keeps_mode_and_replaces_contents() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.env");
        fs::write(&path, "RVAULT_SYNC_BIND=127.0.0.1:8787\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        write_env_file_atomic(&path, "RVAULT_SYNC_TUNNEL=1\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "RVAULT_SYNC_TUNNEL=1\n");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn default_linux_path_matches_the_systemd_unit() {
        #[cfg(not(target_os = "macos"))]
        assert_eq!(default_env_file(), PathBuf::from(LINUX_ENV_FILE));
        #[cfg(target_os = "macos")]
        assert!(default_env_file().ends_with("Library/Application Support/rvault-sync/sync.env"));
    }
}
