# Connecting the apps

You get the right place in each app to paste the sync server address, token, or invite code.

The sync server never sees the **master password**. Each device still needs the server address and a token or invite code.

1. Check that the sync server is up.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health check before connecting an app.](apps-1-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.2"}
```

2. Open the manual for the app you are connecting.

- rContact: [https://mjoconr.github.io/rContact/](https://mjoconr.github.io/rContact/)
- rVaultWiki: [https://mjoconr.github.io/rVaultWiki/](https://mjoconr.github.io/rVaultWiki/)
- rCamMonitor: use the rCamMonitor manual

3. In the app, paste the values from this server.

| What you have | rVaultWiki | rContact | rCamMonitor |
|---|---|---|---|
| Main vault token and server URL | Settings → Sync | Settings → Sync | Settings → Sync |
| Shared vault token | Settings → Sync | Settings → Shared | Settings → Shared |
| Creator token | — | Settings → Shared | Settings → Shared |
| Invite code | Settings → Sync | Settings → Sync | Settings → Shared |

## Done

The vault list shows the demo vaults this server can sync.

![Vault list with yard-cameras highlighted.](apps-done-linux.png)

```text
yard-cameras                           rCamMonitor          0      0        0 B  -                          1  Yard cameras
```

## If it goes wrong

- Wrong screen: main vaults use **Settings → Sync**.
- Shared vaults in rContact and rCamMonitor use **Settings → Shared**.
- Sync fails: see [Fix a sync problem](troubleshooting.md).

<details>
<summary>More detail</summary>

Tokens are shown once. Treat them like passwords.

An invite code already holds the server address, vault id and token. It never holds the master password. The person joining sets their own master password.

A member invite from a vault **owner** is a different code (`rvault-join:v1:…`). In rContact and rCamMonitor, join with **Settings → Shared → Join with Invite**.

The **recovery sheet** in each app is where you write the master password. This server cannot print that sheet and cannot reset the password.

App manuals:

- rContact sync: [https://mjoconr.github.io/rContact/](https://mjoconr.github.io/rContact/)
- rVaultWiki sync: [https://mjoconr.github.io/rVaultWiki/](https://mjoconr.github.io/rVaultWiki/)
- rCamMonitor: follow that app's own manual

</details>
