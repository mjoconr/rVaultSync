# Back up and upgrade

You get a backup of the vault database, then a running server on the new version.

1. Back up the database.

```bash
sqlite3 /var/lib/rvault-sync/sync.sqlite ".backup /var/lib/rvault-sync/sync.sqlite.bak"
```

![Backup file listing for sync.sqlite.bak.](updates-1-linux.png)

```text
-rw-r--r-- 1 ubuntu ubuntu 94208 Dec 29 23:43 /var/lib/rvault-sync/sync.sqlite.bak
```

2. After an upgrade, check health.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health check after backup.](updates-done-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.2"}
```

## Done

The health check answers, and vaults stay in the database.

![Health check showing status ok after the backup.](updates-done-linux.png)

## If it goes wrong

- Backup file missing: check the path and free disk space.
- Health fails after upgrade: put the old program back and restart.
- Tunnel URL changed: restore the `opentunnel` folder with the database.

<details>
<summary>More detail</summary>

Back up the whole data folder: `/var/lib/rvault-sync/` on Linux, or `~/Library/Application Support/rvault-sync/` on a Mac.

If you copy `sync.sqlite` by hand, stop the service first. Also copy `-wal` and `-shm` if they exist.

On Linux, `deploy/update.sh` can check the latest release, verify the download, install it, and roll back if `/health` fails. The timer is `rvault-sync-updater.timer`.

On a Mac, use `rvault-sync update`.

Tokens and vaults stay in the database across upgrades.

If you are coming from `rcontact-sync-server`, see [Move from the old sync server](upgrading.md).

The backup picture is from a demo database. File size and time will differ on your server.

</details>
