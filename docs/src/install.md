# Install the sync server

You get rVaultSync installed and ready to make the first vault token.

1. Check the program version.

```bash
rvault-sync-server --version
```

![Version line for rvault-sync-server 0.5.3.](install-1-linux.png)

```text
rvault-sync-server 0.5.3
```

2. Read the command list.

```bash
rvault-sync-server --help
```

![Help text starting with Usage.](install-2-linux.png)

```text
Usage: rvault-sync-server [OPTIONS] [COMMAND]
```

3. Make a token for the first vault. Copy it now. The pictures hide the real token.

```bash
sudo -u rvault-sync rvault-sync-server token create family-contacts --app rContact --label "Laptop"
```

![New token output for vault family-contacts, with a placeholder token.](install-3-linux.png)

```text
New token 9e35c000b7611679 for vault family-contacts (Laptop):

rvs_EXAMPLE_TOKEN_DO_NOT_USE
```

## Done

The vault list shows the new vault.

![Vault list with family-contacts highlighted.](install-done-linux.png)

```text
family-contacts                        rContact             0      0        0 B  -                          1  Family contacts
```

## If it goes wrong

- `command not found`: put `rvault-sync-server` in `/usr/local/bin`.
- The health check is silent: see [Check the sync server is running](running.md).
- The token command cannot find the database: start the server once, then retry.

<details>
<summary>More detail</summary>

Downloads are on the [Releases page](https://github.com/mjoconr/rVaultSync/releases). Check `SHA256SUMS` before you install.

On Linux, a small Debian machine is enough. The database lives in `/var/lib/rvault-sync/sync.sqlite`. Settings live in `/etc/rvault-sync/sync.env`.

```bash
apt update && apt install -y curl ca-certificates jq
ARCH=$(uname -m)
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
```

On a Mac, run `bash deploy/macos/install.sh`. Then use `rvault-sync status` and `rvault-sync admin`.

To build from source you need Rust 1.89 or newer: `cargo build --release`.

The pictures on this page come from a demo database, not from a live server.

</details>
