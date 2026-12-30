# Move from the old sync server

You get the same vaults and tokens on rVaultSync, with no app changes.

1. After the swap, list the vaults.

```bash
sudo -u rcontact rvault-sync-server vault list
```

![Vault list after opening a demo database.](upgrading-1-linux.png)

```text
family-contacts                        rContact             0      0        0 B  -                          1  Family contacts
work-wiki                              rVaultWiki           0      0        0 B  -                          1  Work wiki
yard-cameras                           rCamMonitor          0      0        0 B  -                          1  Yard cameras
```

2. Check health.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health check reporting rvault-sync-server.](upgrading-done-linux.png)

## Done

`/health` names `rvault-sync-server`.

![Health check after the upgrade.](upgrading-done-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.3"}
```

## If it goes wrong

- Old service still running: stop `rcontact-sync-server` first.
- Database not found: keep the old path, or copy the file to the new folder.
- Apps fail: confirm they still have the same tokens.

<details>
<summary>More detail</summary>

rVaultSync reads an `rcontact-sync-server` 0.3.x database, or an `rvaultwiki-sync-server` database, as it is. Tokens stay valid. Old tokens become **owner** tokens.

**Keep the old layout:** install the new program, point the old service at it, and keep `/var/lib/rcontact/sync.sqlite`.

**Move to the new layout:** copy the database to `/var/lib/rvault-sync/sync.sqlite`, then follow [Install the sync server](install.md). Keep the old file until every device syncs.

Default size limits are now 32 MiB per record and 160 MiB per upload.

The vault list picture is from a demo database, not from an old production file.

</details>
