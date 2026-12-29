# See what the sync server does

You get a small **sync server** that stores locked vault data for rContact, rVaultWiki and rCamMonitor.

This manual is for the person who runs that server. The pictures use demo vaults and `https://sync.example.com`.

1. Ask the program what it can do.

```bash
rvault-sync-server --help
```

![Help text listing admin, vault, token and invite commands.](introduction-1-linux.png)

```text
Commands:
  serve          Serve the HTTP sync API
  admin          Interactive terminal UI
  vault          Inspect, tag or delete vaults
  token          Manage per-vault tokens
  invite         Create one-step invite codes
```

2. List the demo vaults.

```bash
sudo -u rvault-sync rvault-sync-server vault list
```

![Vault list with family-contacts, work-wiki and yard-cameras.](introduction-2-linux.png)

```text
VAULT_ID                               APP          ENVELOPES    DEL       SIZE  LAST UPDATED          TOKENS  NOTE
family-contacts                        rContact             0      0        0 B  -                          1  Family contacts
work-wiki                              rVaultWiki           0      0        0 B  -                          1  Work wiki
yard-cameras                           rCamMonitor          0      0        0 B  -                          1  Yard cameras
```

## Done

The health check answers, so the sync server is ready for the next page.

![Health check showing status ok.](introduction-done-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.2"}
```

Start with [Install the sync server](install.md). Then [Connecting the apps](apps.md).

<details>
<summary>More detail</summary>

The apps lock every record on the device with the **master password**. The sync server never sees that password, the vault key, or the unlocked records.

It does see vault ids, record ids, times, sizes, and the app and note labels you type. Those labels stay on the server.

There is no web admin page. You manage vaults over SSH with commands or the admin screen.

If a vault is only on one device and never syncs, you do not need this server.

This manual describes rVaultSync 0.5.2.

</details>
