# Read the protocol

You get the health check and a map of the HTTP paths other programs use.

1. Call health.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health JSON with the service name highlighted.](developers-1-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.3"}
```

## Done

The same health check still answers ok.

![Health check for developers.](developers-done-linux.png)

<details>
<summary>More detail</summary>

Vault sync paths need `Authorization: Bearer <token>` for that vault.

| Path | Who | What |
|---|---|---|
| `GET /health` | anyone | Status and version |
| `GET /v1/vaults/{id}/pull` | vault token | Fetch locked records |
| `POST /v1/vaults/{id}/push` | vault token | Send locked records |
| `GET /v1/vaults/{id}/events` | vault token | Live update pings |
| `GET /v1/vaults/{id}/status` | vault token | Owner or member role |
| `DELETE /v1/vaults/{id}` | owner | Wipe the vault |
| `POST /v1/vaults` | creator token | Make a vault |
| `POST /v1/vaults/{id}/invites` | owner | Make a member invite |
| `POST /v1/invites/redeem` | invite code | Get a member token |

A missing token gets **401**. A cancelled token gets **403** `token_revoked`. A wiped vault gets **410** `vault_wiped` only for a caller that still holds a token from that vault.

Admin invite codes start with `rvault-invite:v1:`. Member invites start with `rvault-join:v1:`.

Build and test:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Rebuild the pictures in this manual:

```bash
python3 docs/generate-screenshots.py
```

Preview: `mdbook serve docs`.

</details>
