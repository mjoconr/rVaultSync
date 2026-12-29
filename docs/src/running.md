# Running the server

## Try it quickly

```bash
./rvault-sync-server --db ./sync.sqlite --bind 127.0.0.1:8787
```

With no subcommand the program serves the sync API (the same as `serve`). Press **Ctrl-C** to stop it.

Check it from another terminal:

```bash
curl -s http://127.0.0.1:8787/health
# {"status":"ok","service":"rvault-sync-server","version":"…"}
```

## As a service

- **Linux:** the systemd unit `rvault-sync-server` starts it at boot. See [Installing](install.md#linux-server-proxmox-lxc--caddy).
  ```bash
  systemctl status rvault-sync-server
  journalctl -u rvault-sync-server -f
  ```
- **macOS:** the launchd agent from the installer. Use `rvault-sync status`, `rvault-sync logs` and `rvault-sync restart`.

## Connecting apps

In production the server should be reached over **HTTPS**. Apps refuse plain `http://` except for localhost, local network addresses and Tailscale addresses.

If the machine has no public IP, you can turn on the optional [reverse tunnel](tunnel.md). The public URL is an `https://` address.

In the app, enter the server address (for example `https://sync.example.com`) and the vault's token in that app's sync settings. The **Vault ID** shown there is the id the server uses for that vault.

Where those settings live depends on the app:

- **rVaultWiki:** **Settings → Sync** (one vault).
- **rContact:** the main vault is **Settings → Sync**. Shared vaults are moving to **Settings → Shared**.
- **rCamMonitor:** shared vaults are **Settings → Shared** (Create Shared Vault, Join with Invite, Members, Invite).

A **creator token** is used to create a shared vault in the app. An **invite code** is pasted in the same place that app uses to join a vault.

## Live updates

While an app has a vault open it can keep a connection to the server, and the server tells it when another device has synced, so changes show up within a second or two. The message contains only a sequence number, never data. This needs rVaultSync 0.2.0 or newer; with older servers the apps just sync on demand.
