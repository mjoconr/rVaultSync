# Change the sync server settings

You get the public address and listen address saved for invite codes and the service.

1. Write the demo settings.

```bash
cat sync.env
```

![Settings file with the public URL highlighted.](configuration-1-linux.png)

```text
RVAULT_SYNC_PUBLIC_URL=https://sync.example.com
RVAULT_SYNC_BIND=127.0.0.1:8787
```

2. Restart the sync server after you save the file.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health check after settings are in place.](configuration-done-linux.png)

## Done

The health check still answers with the version.

![Health check showing version 0.5.4.](configuration-done-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.4"}
```

## If it goes wrong

- Invite create asks for a URL: set `RVAULT_SYNC_PUBLIC_URL`.
- Upload too large: raise the size limits, then restart.
- Settings ignored: restart the service after the edit.

<details>
<summary>More detail</summary>

On Linux the file is `/etc/rvault-sync/sync.env`. On a Mac it is `~/Library/Application Support/rvault-sync/sync.env`.

| Setting | Default | Meaning |
|---|---|---|
| `RVAULT_SYNC_DB` | `rvault-sync.sqlite` | Database file |
| `RVAULT_SYNC_BIND` | `127.0.0.1:8787` | Listen address |
| `RVAULT_SYNC_MAX_CIPHERTEXT_MIB` | `32` | Largest locked record |
| `RVAULT_SYNC_MAX_BODY_MIB` | `160` | Largest upload |
| `RVAULT_SYNC_PUBLIC_URL` | none | Address put into invite codes |
| `RVAULT_SYNC_TUNNEL` | off | Turn on the tunnel |

To turn the tunnel on or off without editing the file, run `sudo rvault-sync-server tunnel on` or `sudo rvault-sync-server tunnel off`. See [Turn on the tunnel](tunnel.md).

Older `RCONTACT_SYNC_*` and `RVAULTWIKI_SYNC_*` names still work.

`RUST_LOG=debug` adds log lines. Tokens and vault contents are never logged.

</details>
