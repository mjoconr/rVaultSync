# Installing

Prebuilt downloads are on the [rVaultSync Releases page](https://github.com/mjoconr/rVaultSync/releases):

| System | Download |
|---|---|
| Linux x86_64 | `rvault-sync-server-x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64 | `rvault-sync-server-aarch64-unknown-linux-gnu.tar.gz` |
| macOS Apple Silicon | `rvault-sync-server-aarch64-apple-darwin.tar.gz` (signed and notarized) |
| macOS Intel | `rvault-sync-server-x86_64-apple-darwin.tar.gz` (signed and notarized) |

Each release also has `SHA256SUMS`. Check the download before you install it:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

On macOS, `shasum -a 256 -c SHA256SUMS` does the same job. The Linux updater and the Mac installer check the checksum for you.

The release tarball also contains the `deploy/` scripts and the systemd unit used below.

## Data directory

The server keeps one SQLite database. On a typical Linux install that file is:

```text
/var/lib/rvault-sync/sync.sqlite
```

The directory is created `0700` and the database `0600`, owned by the `rvault-sync` user. Settings live in `/etc/rvault-sync/sync.env` (`chmod 600`).

If you turn on the [reverse tunnel](tunnel.md), its identity and private key live next to the database, in `/var/lib/rvault-sync/opentunnel/`.

On a Mac installed with the installer, the data directory is `~/Library/Application Support/rvault-sync/`.

## Linux server (systemd)

A small unprivileged Debian 12 container is enough (1 core, 512 MB RAM, 4 GB disk). If you will use your own domain, give it a DNS name such as `sync.example.com` with ports 80 and 443 forwarded to it. If the machine has no public IP, you can skip that and use the [reverse tunnel](tunnel.md) instead.

```bash
apt update && apt install -y curl ca-certificates jq
ARCH=$(uname -m)   # x86_64 or aarch64
curl -fsSLO https://github.com/mjoconr/rVaultSync/releases/latest/download/rvault-sync-server-${ARCH}-unknown-linux-gnu.tar.gz
curl -fsSLO https://github.com/mjoconr/rVaultSync/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar xzf rvault-sync-server-${ARCH}-unknown-linux-gnu.tar.gz
cd rvault-sync-server-${ARCH}-unknown-linux-gnu

install -m 0755 rvault-sync-server /usr/local/bin/
useradd --system --home /var/lib/rvault-sync --shell /usr/sbin/nologin rvault-sync
install -d -m 0750 /etc/rvault-sync
install -m 0644 deploy/systemd/rvault-sync-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rvault-sync-server
curl -s http://127.0.0.1:8787/health
```

The health check should answer with `"status":"ok"` and `"version":"0.5.2"` (or the version you installed).

The unit is [`deploy/systemd/rvault-sync-server.service`](https://github.com/mjoconr/rVaultSync/blob/main/deploy/systemd/rvault-sync-server.service). It runs as the dedicated `rvault-sync` user with `ProtectSystem=strict`, no capabilities, a syscall filter and `UMask=0077`. Optional overrides go in `/etc/rvault-sync/sync.env`, for example `RVAULT_SYNC_MAX_BODY_MIB=256` or `RVAULT_SYNC_TUNNEL=1`.

Then:

1. Make the server reachable: [Reaching the server](expose.md).
2. Create a token: [Managing vaults and tokens](cli.md).
3. Enter the URL and token in the app: [Connecting the apps](apps.md).

To install the checksum-verifying auto-updater, see [Automatic updates](updates.md).

### Backups

Back up the whole data directory, `/var/lib/rvault-sync/`. It contains encrypted records and token hashes. If the reverse tunnel is on, that directory also holds the tunnel identity; keep it so the public URL stays the same after a restore.

Use your normal backup, or:

```bash
sqlite3 /var/lib/rvault-sync/sync.sqlite ".backup /var/lib/rvault-sync/sync.sqlite.bak"
```

Stop the service first if you copy the live database files by hand (`sync.sqlite`, plus `-wal` and `-shm` if they exist).

### Upgrades

Replace the binary, restart the service, and check `/health`. Tokens and vaults stay in the database. See [Automatic updates](updates.md). If you are coming from `rcontact-sync-server`, see [Upgrading](upgrading.md).

## macOS

The installer sets up the server as a per-user background service that starts at login. It needs no `sudo`, checks the download's checksum, and refuses to install a binary that is not signed by the expected Developer ID.

```bash
curl -fsSL https://raw.githubusercontent.com/mjoconr/rVaultSync/main/deploy/macos/install.sh | bash
# or, from a downloaded release tarball:
bash deploy/macos/install.sh
```

It installs `rvault-sync-server` and a helper command `rvault-sync` into `~/.local/bin`, and keeps its data in `~/Library/Application Support/rvault-sync/`. The starter `sync.env` is kept as-is on later updates.

```bash
rvault-sync status       # version, service state, health
rvault-sync logs         # log file (-f to follow)
rvault-sync restart      # after editing the settings file
rvault-sync stop         # stays stopped until: rvault-sync start
rvault-sync update       # latest release, checksum-verified
rvault-sync admin        # interactive terminal screen
rvault-sync uninstall    # removes the service and programs, keeps the database (--purge deletes it)
```

By default the server listens on `127.0.0.1:8787`, which is fine for apps on the same Mac. To reach it from other devices, see [Reaching the server](expose.md). You can change `RVAULT_SYNC_BIND` in the settings file, put a TLS proxy in front, or turn on the reverse tunnel.

## Build from source

You need Rust stable 1.89 or newer.

```bash
git clone https://github.com/mjoconr/rVaultSync.git
cd rVaultSync
cargo build --release
./target/release/rvault-sync-server --help
```
