# Shared vaults and creator tokens

A trusted device can create a vault on the server and invite other people, without an administrator minting a new invite over SSH for every shared vault.

The server still never sees master passwords, vault names in plaintext, or decrypted records. Tokens and invite codes are random, shown once, and stored only as SHA-256 hashes.

## Two kinds of token

| Kind | Who issues it | What it can do |
|---|---|---|
| **Creator token** | Server administrator (CLI) | Create new vaults (`POST /v1/vaults`). It cannot sync a vault. |
| **Owner sync token** | Administrator, admin invite, or vault creation | Sync that vault, mint member invites or member tokens, list members, revoke members. |
| **Member sync token** | Vault owner | Sync that vault only. |

An ordinary member token cannot create vaults, mint invites, list tokens, or revoke anyone.

Environment and flag tokens (`RVAULT_SYNC_TOKEN` / `RVAULT_SYNC_TOKENS`) can still sync. They cannot create vaults or administer membership over HTTP.

## Issue a creator token

On the server:

```bash
sudo -u rvault-sync rvault-sync-server creator-token create --label "Alice iPhone"
sudo -u rvault-sync rvault-sync-server creator-token create --label "Alice iPhone" --expires-in-days 90 --max-vaults 10
sudo -u rvault-sync rvault-sync-server creator-token list
sudo -u rvault-sync rvault-sync-server creator-token revoke <token_id>
```

The token is printed once. `creator-token list` shows id, label, timestamps, quota and status — never the secret. Give the token only to a trusted device.

## Create a vault from the app

The app sends the creator token as `Authorization: Bearer <creator_token>`:

```http
POST /v1/vaults
Authorization: Bearer <creator_token>
Content-Type: application/json

{"label": "Alice iPhone"}
```

The server replies **201** with a new `vault_id` and an **owner** sync token (shown once):

```json
{"vault_id":"3f2b6c1e-0000-4000-8000-00000000000a","token":"…","token_id":"…","role":"owner","label":"Alice iPhone"}
```

`vault_id` may be supplied by the client if it is unused. A vault sync token (owner or member) calling this endpoint gets **403**. A missing or unknown token gets **401**.

## Invite a member

The owner mints a one-time join code (handy for a QR code):

```http
POST /v1/vaults/{vault_id}/invites
Authorization: Bearer <owner_token>

{"label": "Bob", "expires_in_secs": 86400}
```

The response includes `code` (`rvault-join:v1:…`), `invite_id` and `expires_at`. Default lifetime is 7 days (minimum 1 minute, maximum 30 days).

The other person redeems it (no bearer token):

```http
POST /v1/invites/redeem

{"code": "rvault-join:v1:…", "label": "Bob phone"}
```

They receive a **member** sync token for that vault only. The code works once. Existing administrator invite codes (`rvault-invite:v1:…`) are unchanged: they still carry a vault id and token and are pasted into the app; they are not redeemed through this endpoint.

The owner can also mint a member token directly:

```http
POST /v1/vaults/{vault_id}/tokens
Authorization: Bearer <owner_token>

{"label": "Bob tablet"}
```

## List and revoke members

```http
GET  /v1/vaults/{vault_id}/tokens
GET  /v1/vaults/{vault_id}/invites
POST /v1/vaults/{vault_id}/tokens/{token_id}/revoke
POST /v1/vaults/{vault_id}/invites/{invite_id}/revoke
```

All of these need the vault's **owner** token. Lists never include raw tokens or invite codes. An owner can revoke **member** tokens and unredeemed member invites on **that** vault only. After a member token is revoked, the next sync request with it is rejected; the owner keeps syncing.

A member token on these endpoints gets **403**. An owner token for a different vault gets **401**, so the response does not reveal whether the other vault exists.

## Existing databases

On first open, rVaultSync adds a `role` column to `vault_tokens` and the new creator-token and member-invite tables. Tokens that were already in the database become **owner** tokens: they were issued by the administrator to the vault's primary user, they keep syncing exactly as before, and that user can now invite members without another SSH step.

Administrator commands `token create` and `invite create` still issue owner tokens by default. `token create --role member` issues a member token if you need one.

See [Protocol and development](developers.md) for the full endpoint list.
