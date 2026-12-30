# Fix a sync problem

You get the usual checks when an app cannot sync.

1. Ask the health page.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health check used when sync fails.](troubleshooting-done-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.4"}
```

2. If an admin command cannot find the database, the error looks like this.

```bash
rvault-sync-server --db ./missing.sqlite vault list
```

![Error that the database file was not found.](troubleshooting-1-linux.png)

```text
error: database demo-run/missing.sqlite not found — start the server once (it creates the file) or pass --db / RVAULT_SYNC_DB
```

## Done

A healthy server answers ok.

![Health check showing status ok.](troubleshooting-done-linux.png)

## If it goes wrong

- No health answer: check the service and the logs.
- App offline: the address must be `https://`, unless it is local.
- 401: make a new token for that vault and paste it in the app.

<details>
<summary>More detail</summary>

**403** `token_revoked` means that token was cancelled. Make a new one.

**410** `vault_wiped` means the shared vault was wiped. The app should delete its local copy.

Lost token: tokens are shown once. Use `token create` or `token rotate`, then update every device.

Upload too large: raise the size limits and the HTTPS body limit, then restart.

Tunnel has no URL: run `sudo rvault-sync-server tunnel on`, then `tunnel status` if the address is not ready yet. If `tunnel status` says the tunnel has never been turned on, that is normal on a new server.

Invite create asks for a URL: set `RVAULT_SYNC_PUBLIC_URL` to `https://sync.example.com` or your real public address.

Questions: [github.com/mjoconr/rVaultSync/issues](https://github.com/mjoconr/rVaultSync/issues)

</details>
