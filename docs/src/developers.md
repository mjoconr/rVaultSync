# Protocol and development

## Protocol

Sync endpoints need `Authorization: Bearer <token>` valid for that vault. Ids are 1–128 characters of `A-Z a-z 0-9 - _`. Creating a vault needs a **creator** token. Membership endpoints need that vault's **owner** token. Redeeming a member invite needs the invite code, not a bearer token.

| Endpoint | Purpose |
|---|---|
| `GET /health` | Status, service name and version |
| `GET /v1/vaults/{vault_id}/pull?since={seq}[&limit={n}]` | Encrypted records newer than `seq`. `limit` is 1–500, default 500 |
| `POST /v1/vaults/{vault_id}/push` | Upload encrypted records |
| `GET /v1/vaults/{vault_id}/events` | Live-update notifications (Server-Sent Events) |
| `POST /v1/vaults` | Creator token: provision a vault; returns `vault_id` and an owner token |
| `POST /v1/vaults/{vault_id}/invites` | Owner: mint a one-time member invite (`rvault-join:v1:…`) |
| `GET /v1/vaults/{vault_id}/invites` | Owner: list member invites (never the codes) |
| `POST /v1/vaults/{vault_id}/invites/{invite_id}/revoke` | Owner: revoke an unredeemed member invite |
| `POST /v1/invites/redeem` | Redeem a member invite for a member sync token |
| `POST /v1/vaults/{vault_id}/tokens` | Owner: mint a member token directly |
| `GET /v1/vaults/{vault_id}/tokens` | Owner: list tokens (id, label, role, timestamps; never secrets) |
| `POST /v1/vaults/{vault_id}/tokens/{token_id}/revoke` | Owner: revoke a member token on this vault |

A member token on a membership endpoint gets **403**. A token for another vault gets **401**. Existing `rvault-invite:v1:` administrator invites are unchanged and are not redeemed at `/v1/invites/redeem`. See [Shared vaults](shared-vaults.md).

- If a pushed record changed on the server after `base_seq`, the push is rejected with **409**; the client pulls, merges and retries.
- Only the newest version of each record is kept.
- Records, uploads or bodies over the size limits get **413**.
- Live-update events carry only a sequence number and a count, never data. A `: keepalive` comment is sent every 25 seconds. Servers older than 0.2.0 answer 404 for `/events`.

The Rust types are in [`src/protocol.rs`](https://github.com/mjoconr/rVaultSync/blob/main/src/protocol.rs).

## Invite code format

Administrator invites: `rvault-invite:v1:` followed by URL-safe base64 (no padding) of compact JSON with the version, url, vault id, token, and optionally app and label. Those codes already contain the bearer token.

Member invites minted by a vault owner: `rvault-join:v1:` plus 64 hex characters. Redeem once at `POST /v1/invites/redeem`.

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo audit
```

## This manual

Built with [mdBook](https://rust-lang.github.io/mdBook/) from `docs/` and published to GitHub Pages by `.github/workflows/docs.yml`. Preview locally with `mdbook serve docs`.
