# Installing

Prebuilt downloads are on the [rVaultSync Releases page](https://github.com/mjoconr/rVaultSync/releases):

| System | Download |
|---|---|
| Linux x86_64 | `rvault-sync-server-x86_64-unknown-linux-gnu.tar.gz` |
| Linux arm64 | `rvault-sync-server-aarch64-unknown-linux-gnu.tar.gz` |
| macOS Apple Silicon | `rvault-sync-server-aarch64-apple-darwin.tar.gz` (signed and notarized) |
| macOS Intel | `rvault-sync-server-x86_64-apple-darwin.tar.gz` (signed and notarized) |

Each release also has `SHA256SUMS` so you can check the download.

## Linux server (Proxmox LXC + Caddy)

A small unprivileged Debian 12 container is enough (1 core, 512 MB RAM, 4 GB disk). Give it a DNS name such as `sync.example.com` with ports 80 and 443 forwarded to it.

Inside the container:

```bash
apt update && apt install -y curl ca-certificates jq caddy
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

The health check should answer with `"status":"ok"`.

The service runs as the dedicated `rvault-sync` user. Its database lives in `/var/lib/rvault-sync`. Optional settings go in `/etc/rvault-sync/sync.env`.

### HTTPS with Caddy

Copy `deploy/Caddyfile.example` to `/etc/caddy/Caddyfile`, replace `sync.example.com` with your name, and run `systemctl reload caddy`. Caddy gets and renews the certificate itself. If the server is only reached over your local network or Tailscale, you can skip Caddy.

Then create a token: see [Managing vaults and tokens](cli.md).

### Backups

Back up `/var/lib/rvault-sync/`. It contains encrypted data only. Use your normal backup, or `sqlite3 sync.sqlite ".backup …"`.

## macOS

The installer sets up the server as a per-user background service that starts at login. It needs no `sudo`, checks the download's checksum, and refuses to install a binary that is not signed by the expected Developer ID.

```bash
curl -fsSL https://raw.githubusercontent.com/mjoconr/rVaultSync/main/deploy/macos/install.sh | bash
# or, from a downloaded release tarball:
bash deploy/macos/install.sh
```

It installs `rvault-sync-server` and a helper command `rvault-sync` into `~/.local/bin`, and keeps its data in `~/Library/Application Support/rvault-sync/`.

```bash
rvault-sync status       # version, service state, health
rvault-sync logs         # log file (-f to follow)
rvault-sync restart      # after editing the settings file
rvault-sync stop         # stays stopped until: rvault-sync start
rvault-sync update       # latest release, checksum-verified
rvault-sync admin        # interactive terminal screen
rvault-sync uninstall    # removes the service and programs, keeps the database (--purge deletes it)
```

By default the server listens on `127.0.0.1:8787`, which is fine for apps on the same Mac. To reach it from other devices, change `RVAULT_SYNC_BIND` in the settings file, or put a TLS proxy in front.

## Build from source

You need Rust stable 1.89 or newer.

```bash
git clone https://github.com/mjoconr/rVaultSync.git
cd rVaultSync
cargo build --release
./target/release/rvault-sync-server --help
```
