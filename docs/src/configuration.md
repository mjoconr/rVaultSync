# Configuration

Every option can be set with a command-line flag or an environment variable. On a Linux server the environment variables usually go in `/etc/rvault-sync/sync.env` (readable only by the service).

| Flag | Environment variable | Default | Meaning |
|---|---|---|---|
| `--db` | `RVAULT_SYNC_DB` | `rvault-sync.sqlite` | SQLite database file |
| `--bind` | `RVAULT_SYNC_BIND` | `127.0.0.1:8787` | Address to listen on. Keep it on the machine itself and put an HTTPS proxy in front |
| `--max-ciphertext-mib` | `RVAULT_SYNC_MAX_CIPHERTEXT_MIB` | `32` | Maximum size of one encrypted record |
| `--max-body-mib` | `RVAULT_SYNC_MAX_BODY_MIB` | `160` | Maximum size of one upload from an app |
| `--token` | `RVAULT_SYNC_TOKEN` | none | Optional older-style token valid for **all** vaults (at least 16 characters) |
| `--token-file` | `RVAULT_SYNC_TOKEN_FILE` | none | File whose first line is such a token |
| `--vault-tokens` | `RVAULT_SYNC_TOKENS` | none | Optional older-style per-vault tokens, `vault_id=token,…` |
| `invite create --url` | `RVAULT_SYNC_PUBLIC_URL` | none | Public `https://` address of the server, put into invite codes |
| `--tunnel` | `RVAULT_SYNC_TUNNEL` | off | Publish the server through an OpenTunnel reverse tunnel. See [Reverse tunnel](tunnel.md) |
| `--tunnel-api` | `RVAULT_SYNC_TUNNEL_API` | `https://opentunnel.xyz` | Relay API URL. Also reads `OPENTUNNEL_API` when this is unset |
| `--tunnel-route` | `RVAULT_SYNC_TUNNEL_ROUTE` | random, then saved | Route label in the public URL. `@` uses the tunnel hostname itself |
| `--tunnel-dir` | `RVAULT_SYNC_TUNNEL_DIR` | next to the database | Directory for the tunnel identity and private key |

Per-vault tokens stored in the database (see [CLI](cli.md)) are the recommended way to give access. The older flag and environment tokens still work, but changing them needs a restart.

Each `RVAULT_SYNC_*` variable falls back to the older `RCONTACT_SYNC_*` and then `RVAULTWIKI_SYNC_*` names, so existing settings files keep working.

Set `RUST_LOG=debug` for more detailed logs. Tokens and contents are never logged.

Restart the service after changing settings.
