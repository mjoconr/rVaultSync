# rVaultSync

rVaultSync is a small **sync server** for rContact, rVaultWiki and rCamMonitor.

The apps lock vault data on the device. The server stores only locked records. It never sees the **master password**.

**Manual:** [https://mjoconr.github.io/rVaultSync/](https://mjoconr.github.io/rVaultSync/)

This README describes **v0.5.3**. Server setup lives in the manual.

## Check the sync server

```bash
curl -s http://127.0.0.1:8787/health
```

![Health check showing status ok.](docs/src/running-1-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.3"}
```

## See your vaults

```bash
sudo -u rvault-sync rvault-sync-server vault list
```

![Demo vault list.](docs/src/cli-1-linux.png)

## Where to go next

1. [Install the sync server](https://mjoconr.github.io/rVaultSync/install.html)
2. [Give the sync server a public address](https://mjoconr.github.io/rVaultSync/expose.html)
3. [Connecting the apps](https://mjoconr.github.io/rVaultSync/apps.html)
4. [Create an invite code](https://mjoconr.github.io/rVaultSync/invites.html)
5. [Make a shared vault creator token](https://mjoconr.github.io/rVaultSync/shared-vaults.html)
6. [Back up and upgrade](https://mjoconr.github.io/rVaultSync/updates.html)

App manuals:

- rContact: [https://mjoconr.github.io/rContact/](https://mjoconr.github.io/rContact/)
- rVaultWiki: [https://mjoconr.github.io/rVaultWiki/](https://mjoconr.github.io/rVaultWiki/)
- rCamMonitor: use the rCamMonitor manual

## Developers

Protocol notes are on [Read the protocol](https://mjoconr.github.io/rVaultSync/developers.html).

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Rebuild the manual pictures:

```bash
python3 docs/generate-screenshots.py
```

## License

[MIT](LICENSE) © 2026 Mike O'Connor
