# What is rVaultSync?

**rVaultSync** (`rvault-sync-server`) is a small, self-hosted **end-to-end encrypted sync server** for the rApps:

- [rContact](https://github.com/mjoconr/rContact) — contacts and saved logins
- [rVaultWiki](https://github.com/mjoconr/rVaultWiki) — encrypted wiki pages
- [rCamMonitor](https://github.com/mjoconr/rCamMonitor) — camera vaults, including shared vaults

You run it on your own machine or server. Your devices encrypt everything **on the device**, then send only ciphertext. The server stores those encrypted envelopes and hands them back. It **never sees plaintext**, master passwords, or vault keys.

Even if the server or its disk were copied, it would reveal only encrypted records, record ids, timestamps, device ids and sizes.

- **One small program** with one SQLite database. One instance can serve every app and any number of vaults.
- **App labels.** Each vault can be tagged with an app name and a note, so you can tell vaults apart. These labels are only for the administrator.
- **Per-vault tokens.** Each vault has its own access tokens. You can create, rotate and revoke them while the server runs.
- **No web admin page.** Vaults and tokens are managed over SSH with commands or an interactive terminal screen.
- **Invite codes** let you add someone to a new vault with a single code.
- **Creator tokens** let a trusted device create a shared vault and invite members, without an administrator minting a code for every share. See [Shared vaults](shared-vaults.md) and [Connecting the apps](apps.md).
- **Two ways to reach it from the internet:** a reverse proxy with your own domain and TLS, or the optional [OpenTunnel reverse tunnel](tunnel.md).

If you only use an app on one device and don't sync, you don't need rVaultSync.

## Who this manual is for

These pages are for someone **self-hosting** the server. You do not need to be a developer. Follow [Installing](install.md), then [Reaching the server](expose.md), then [Connecting the apps](apps.md). The last page is for developers who want the protocol details.

This manual describes **rVaultSync 0.5.2**.
