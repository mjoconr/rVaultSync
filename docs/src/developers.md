# Protocol and development

## Protocol

All endpoints except `/health` need `Authorization: Bearer <token>` valid for that vault. Ids are 1–128 characters of `A-Z a-z 0-9 - _`.

| Endpoint | Purpose |
|---|---|
| `GET /health` | Status, service name and version |
| `GET /v1/vaults/{vault_id}/pull?since={seq}[&limit={n}]` | Encrypted records newer than `seq`. `limit` is 1–500, default 500 |
| `POST /v1/vaults/{vault_id}/push` | Upload encrypted records |
| `GET /v1/vaults/{vault_id}/events` | Live-update notifications (Server-Sent Events) |

- If a pushed record changed on the server after `base_seq`, the push is rejected with **409**; the client pulls, merges and retries.
- Only the newest version of each record is kept.
- Records, uploads or bodies over the size limits get **413**.
- Live-update events carry only a sequence number and a count, never data. A `: keepalive` comment is sent every 25 seconds. Servers older than 0.2.0 answer 404 for `/events`.

The Rust types are in [`src/protocol.rs`](https://github.com/mjoconr/rVaultSync/blob/main/src/protocol.rs).

## Invite code format

`rvault-invite:v1:` followed by URL-safe base64 (no padding) of compact JSON with the version, url, vault id, token, and optionally app and label.

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo audit
```

## This manual

Built with [mdBook](https://rust-lang.github.io/mdBook/) from `docs/` and published to GitHub Pages by `.github/workflows/docs.yml`. Preview locally with `mdbook serve docs`.
