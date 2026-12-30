# Read the protocol

You get the health check and a map of the HTTP paths other programs use.

1. Call health.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health JSON with the service name highlighted.](developers-1-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.4"}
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
| `POST /v1/invite-bundles` | creator token | Make a one-code member invite bundle |
| `PUT /v1/invite-bundles/payload` | creator token | Upload the bundle ciphertext once |
| `GET /v1/invite-bundles` | creator token | List that creator's bundles |
| `POST /v1/invite-bundles/revoke` | creator token | Close a bundle |
| `POST /v1/invite-bundles/params` | anyone | Salt and KDF for a bundle id |
| `POST /v1/invite-bundles/redeem` | anyone | Prove the password and make a personal vault |
| `POST /v1/invite-bundles/confirm` | anyone | Finish joining and drop stored secrets |

A missing token gets **401**. A cancelled token gets **403** `token_revoked`. A wiped vault gets **410** `vault_wiped` only for a caller that still holds a token from that vault.

Admin invite codes start with `rvault-invite:v1:`. Member invites start with `rvault-join:v1:`.

### One-code invite bundles

Bundle ids travel in the JSON body, never in the URL. Every bundle request body is capped at 16 KiB. Demo values only:

Create a bundle:

```http
POST /v1/invite-bundles
Authorization: Bearer <creator-token>
```

```json
{"app":"rCamMonitor","label":"Pat laptop","expires_in_secs":172800,"invites":[{"vault_id":"3f2b6c1e-0000-4000-8000-0000000000aa","invite_id":"00112233aabbccdd"}]}
```

```json
{"id":"0123456789abcdef0123456789abcdef","server_secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expires_at":1798800000000}
```

The server generates the 128-bit `id`. Default lifetime is 48 hours; the maximum is 7 days. Creating a bundle reserves one personal vault against the creator token's `max_vaults`. A quota problem returns **403** `quota exceeded`.

Upload the payload once:

```http
PUT /v1/invite-bundles/payload
Authorization: Bearer <creator-token>
```

```json
{"id":"0123456789abcdef0123456789abcdef","ciphertext":"ZGVtby1jaXBoZXJ0ZXh0","salt":"CQkJCQkJCQkJCQkJCQkJCQ==","kdf":{"alg":"argon2id","m":65536,"t":3,"p":1},"auth_hash":"1111111111111111111111111111111111111111111111111111111111111111"}
```

`kdf.alg` must be `argon2id`. `m` is memory in KiB and must be at least 65536 (64 MiB) and at most 262144. `t` must be 3 to 10. `p` must be 1 to 4. The salt must decode to 16–64 bytes. `auth_hash` is 64 hex characters. A second upload returns **409**. Another creator's bundle returns **404**.

List bundles (no secrets):

```http
GET /v1/invite-bundles
Authorization: Bearer <creator-token>
```

```json
{"bundles":[{"id":"0123456789abcdef0123456789abcdef","app":"rCamMonitor","label":"Pat laptop","state":"open","created_at":1798600000000,"expires_at":1798800000000,"attempts":0,"has_payload":true}]}
```

Revoke:

```http
POST /v1/invite-bundles/revoke
Authorization: Bearer <creator-token>
```

```json
{"id":"0123456789abcdef0123456789abcdef"}
```

Revoking closes the bundle, deletes stored secrets, and revokes unredeemed inner member invites.

Params (no login). Unknown or closed ids get a fake salt of the same shape:

```http
POST /v1/invite-bundles/params
```

```json
{"id":"0123456789abcdef0123456789abcdef"}
```

```json
{"salt":"CQkJCQkJCQkJCQkJCQkJCQ==","kdf":{"alg":"argon2id","m":65536,"t":3,"p":1},"expires_at":1798800000000}
```

Redeem (no login). `auth_key` is 32 bytes as 64 hex characters. `token_hash` is `SHA-256(T_p)` and `retry_hash` is `SHA-256(R)`, each 64 hex characters:

```http
POST /v1/invite-bundles/redeem
```

```json
{"id":"0123456789abcdef0123456789abcdef","auth_key":"1111111111111111111111111111111111111111111111111111111111111111","token_hash":"2222222222222222222222222222222222222222222222222222222222222222","retry_hash":"3333333333333333333333333333333333333333333333333333333333333333"}
```

```json
{"vault_id":"3f2b6c1e-0000-4000-8000-0000000000bb","ciphertext":"ZGVtby1jaXBoZXJ0ZXh0","server_secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```

A wrong password returns **401** `wrong password` with `message` such as `4 tries left`. After 5 failures the bundle is burned. Unknown, expired, revoked, closed, or mismatched retries return **401** `invalid invite`. A retry with the same `retry_hash` and `token_hash` returns the same vault.

Confirm (no login):

```http
POST /v1/invite-bundles/confirm
```

```json
{"id":"0123456789abcdef0123456789abcdef","retry_hash":"3333333333333333333333333333333333333333333333333333333333333333"}
```

```json
{"status":"confirmed"}
```

A mismatch returns **401** `invalid invite`. Confirming deletes the ciphertext and `server_secret`.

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
