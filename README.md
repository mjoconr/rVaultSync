# rVaultSync

**One tiny, self-hosted, end-to-end encrypted sync server for the rApps** —
[rContact](https://github.com/mjoconr/rContact),
[rVaultWiki](https://github.com/mjoconr/rVaultWiki),
[rCamMonitor](https://github.com/mjoconr/rCamMonitor) and anything else that
speaks the same protocol.

**Manual:** [mjoconr.github.io/rVaultSync](https://mjoconr.github.io/rVaultSync/) — installing, exposing, connecting the apps, and managing the server. This README describes **v0.5.2**.

`rvault-sync-server` is a single small binary (Axum + SQLite). Apps encrypt
everything on the device; the server only stores and hands back opaque
encrypted envelopes. **The server never sees plaintext**, master passwords or
vault keys. Even a fully compromised server (or its disk) reveals nothing but
ciphertext, record ids, timestamps, device ids and sizes. There is no web
admin surface: vaults and tokens are managed over SSH with a CLI or an
interactive terminal UI.

- **App-agnostic.** One binary, one database, any number of vaults from any
  number of apps. Tag each vault with an `app` (e.g. `rContact`, `rVaultWiki`,
  `rCamMonitor`) and a `note` so you can tell them apart — purely non-secret
  operator labels.
- **Drop-in compatible** with `rcontact-sync-server` v0.3.x and
  `rvaultwiki-sync-server`: same wire protocol, same SQLite schema, same
  tokens, and it honours the old `RCONTACT_SYNC_*` / `RVAULTWIKI_SYNC_*`
  environment variables. See [Upgrading in place](#upgrading-in-place-from-rcontact-sync-server).
- **Per-vault Bearer tokens**, generated from the OS CSPRNG, shown once, stored
  only as SHA-256 digests and compared in constant time. Create, rotate and
  revoke them while the server runs — the next request sees the change.
  Tokens have a role: **owner** (sync plus inviting members of that vault) or
  **member** (sync only). Existing tokens become owner on upgrade.
- **Creator tokens** let a trusted device provision a new vault over HTTP
  (`POST /v1/vaults`) and receive an owner token, without an SSH invite for
  every shared vault. See [Connecting the apps](#connecting-the-apps) and
  [Shared vaults](https://mjoconr.github.io/rVaultSync/shared-vaults.html).
- **Configurable size ceilings** (defaults: 32 MiB per record, 160 MiB per
  push, 50 000 records per push) so wiki attachments fit alongside contacts.
- Hardened **systemd** unit, **Caddy** example, and a checksum-verifying
  **auto-updater with rollback**.
- Optional **OpenTunnel reverse tunnel** so a machine with no public IP can
  still be reached over HTTPS. Off by default. See [Reverse tunnel](#reverse-tunnel-no-public-ip).

## Contents

- [Quickstart](#quickstart)
- [Installing and running](#installing-and-running)
- [Connecting the apps](#connecting-the-apps)
- [Protocol](#protocol)
- [Configuration](#configuration)
- [CLI reference](#cli-reference)
- [Admin TUI](#admin-tui)
- [Inviting a remote user (one-step invite codes)](#inviting-a-remote-user-one-step-invite-codes)
- [Reverse tunnel (no public IP)](#reverse-tunnel-no-public-ip)
- [Proxmox LXC + Caddy setup](#proxmox-lxc--caddy-setup)
- [macOS](#macos)
- [Automatic updates](#automatic-updates)
- [Backups](#backups)
- [Upgrading in place from rcontact-sync-server](#upgrading-in-place-from-rcontact-sync-server)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Development](#development)
- [License](#license)

## Quickstart

```bash
cargo build --release
./target/release/rvault-sync-server --db ./sync.sqlite --bind 127.0.0.1:8787 &

# Issue a token for a vault (the Vault ID is shown in the app's sync settings).
./target/release/rvault-sync-server --db ./sync.sqlite \
    token create example-vault --app rContact --label "Laptop"

curl -s http://127.0.0.1:8787/health
# {"status":"ok","service":"rvault-sync-server","version":"0.5.2"}
curl -s -H "Authorization: Bearer <token>" \
    "http://127.0.0.1:8787/v1/vaults/example-vault/pull?since=0"
# {"envelopes":[],"latest_seq":0,"has_more":false}
```

In production reach it over HTTPS: either a reverse proxy with your own domain
(see [Proxmox LXC + Caddy setup](#proxmox-lxc--caddy-setup)) or the optional
[reverse tunnel](#reverse-tunnel-no-public-ip). Apps refuse plain `http://`
except for localhost, LAN and Tailscale addresses.

## Installing and running

Prebuilt downloads are on the [Releases page](https://github.com/mjoconr/rVaultSync/releases):
Linux `x86_64` / `aarch64`, and signed macOS Apple Silicon / Intel tarballs.
Each release also publishes `SHA256SUMS`. Check a download before installing:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

On a Linux server, follow [Proxmox LXC + Caddy setup](#proxmox-lxc--caddy-setup)
(the Caddy step is optional if you use the reverse tunnel or only sync on a
LAN). The systemd unit is [`deploy/systemd/rvault-sync-server.service`](deploy/systemd/rvault-sync-server.service).
It stores the database in `/var/lib/rvault-sync/` (`0700` / `0600`) and reads
optional settings from `/etc/rvault-sync/sync.env`.

On a Mac, [`deploy/macos/install.sh`](deploy/macos/install.sh) installs a
per-user launchd agent. See [macOS](#macos).

With no subcommand the binary serves. `systemctl status rvault-sync-server`
and `curl -s http://127.0.0.1:8787/health` confirm it is up. Until you issue a
token, every vault request is rejected.

To upgrade, replace the binary (or use [Automatic updates](#automatic-updates)),
restart, and check `/health`. Vaults and tokens stay in the database.

## Connecting the apps

Each device needs the server address, a vault token (or an invite code), and
the vault's own master password. Tokens are shown once.

| What you have | rVaultWiki | rContact | rCamMonitor |
|---|---|---|---|
| Main vault token and server URL | Settings → Sync | Settings → Sync | Settings → Sync |
| Shared vault token | — | Settings → Shared | Settings → Shared |
| Creator token | — | Settings → Shared → Create Shared Vault | Settings → Shared → Create Shared Vault |
| Administrator invite (`rvault-invite:v1:…`) | Settings → Sync | Settings → Sync | Settings → Shared |

rContact and rCamMonitor shared vaults: save the creator token on the
**Creator token** card in **Settings → Shared**, then **Create Shared Vault**.
The owner invites members from the shared-vault card.
Someone joining a member invite (`rvault-join:v1:…`) uses
**Settings → Shared → Join with Invite**. Details:
[Connecting the apps](https://mjoconr.github.io/rVaultSync/apps.html).

## Protocol

All endpoints except `/health` need `Authorization: Bearer <token>` valid for
that vault. Vault, record and device ids are 1–128 chars of `A-Z a-z 0-9 - _`.

| Endpoint | Body / response |
|---|---|
| `GET /health` | `{"status":"ok","service":"rvault-sync-server","version":"…"}`. Once a reverse tunnel identity exists, also `tunnel_url` and `tunnel_connected` |
| `GET /v1/vaults/{vault_id}/pull?since={seq}[&limit={n}]` | `PullResponse {envelopes:[{seq, record_id, device_id, updated_at, deleted, ciphertext}], latest_seq, has_more}` — `limit` is optional, clamped to `1..=500`, default `500` |
| `POST /v1/vaults/{vault_id}/push` | `PushRequest {base_seq, envelopes:[{record_id, device_id, updated_at, deleted, ciphertext}]}` → `PushResponse {accepted, latest_seq}` |
| `GET /v1/vaults/{vault_id}/events` | Server-Sent Events stream of live-update wake-ups (see [Live updates](#live-updates-sse)) |
| `GET /v1/vaults/{vault_id}/status` | Check-in: `{"vault_id","status":"active","role":"owner"\|"member","token_id"}` |
| `DELETE /v1/vaults/{vault_id}` | Owner token: wipe the vault for every client; **200** `{"vault_id","status":"wiped","wiped_at"}` |
| `POST /v1/vaults` | Creator token: provision a vault; **201** with `vault_id` and an owner token |
| `POST /v1/vaults/{vault_id}/invites` | Owner token: mint a one-time member invite |
| `POST /v1/invites/redeem` | Redeem a member invite for a member sync token |
| `GET /v1/vaults/{vault_id}/tokens` | Owner token: list token metadata (never secrets) |
| `POST /v1/vaults/{vault_id}/tokens` | Owner token: mint a member token |
| `POST /v1/vaults/{vault_id}/tokens/{token_id}/revoke` | Owner token: revoke a member token |

- `ciphertext` is base64; the server stores the decoded bytes.
- **Optimistic concurrency:** if any pushed record changed on the server after
  `base_seq`, the push is rejected with **409** and
  `ErrorResponse {"error": "...", "latest_seq": N}`; the client pulls, merges
  and retries. Errors always use `ErrorResponse` (`latest_seq` is `null`
  otherwise).
- **Compaction:** only the newest version of each record is kept.
- Limits: over-size records, too many records, or an over-size body → **413**.
- A revoked vault token → **403** `{"error":"token_revoked","latest_seq":null,"message":"this vault sync token has been revoked"}`.
- A wiped vault, presented with a token that belonged to it → **410** `{"error":"vault_wiped","latest_seq":null,"vault_id":"…","wiped_at":…}`.
- Unknown tokens stay **401** `unauthorized`, including when probing another vault or a wiped vault id.

### Live updates (SSE)

`GET /v1/vaults/{vault_id}/events` keeps one HTTP connection open and tells a
client when its vault changed, so apps can sync within a second instead of
polling. It uses the same `Authorization: Bearer <token>` check as `pull` and
`push` (**401** for a missing or wrong token, **400** for a malformed vault id)
and answers with `Content-Type: text/event-stream`, `Cache-Control: no-cache`
and `X-Accel-Buffering: no`.

```
event: ready
data: {"seq":1103}

event: update
data: {"seq":1104,"count":1}
```

- `ready` is sent immediately after connecting with the vault's current newest
  `seq` (`0` when empty). A client that reconnects compares it with the `seq`
  it last pulled and pulls again if it is behind, so nothing is missed while
  offline.
- `update` is sent to every listener of the vault whenever a push commits at
  least one envelope: `seq` is the vault's new newest `seq`, `count` the number
  of envelopes in that push. A listener that falls too far behind gets a single
  catch-up `update` with the latest `seq` and `count` `0`.
- `token_revoked` (`data: {"vault_id":"…","reason":"token_revoked"}`) is sent
  only to the live stream that used the revoked token; that stream then closes.
- `vault_wiped` (`data: {"vault_id":"…","reason":"vault_wiped"}`) is sent to
  every live stream on that vault; those streams then close.
- Events are **zero-knowledge**: only `seq` and `count`, never ciphertext,
  record ids or device ids. Treat them as a wake-up, then `pull?since=…`.
- A `: keepalive` comment is sent every 25 seconds so proxies and NATs keep the
  connection open. Clients should reconnect (with backoff) if it drops and
  fall back to pull-on-demand against servers older than `0.2.0` (they answer
  **404**).
- Behind **Caddy** (see [`deploy/Caddyfile.example`](deploy/Caddyfile.example))
  and nginx this works out of the box: Caddy streams `text/event-stream`
  responses as they are written, and the `X-Accel-Buffering: no` header tells
  nginx not to buffer them. No extra proxy configuration is needed.
- Event state is in memory only; a server restart simply drops the
  connections and clients reconnect.

The Rust types live in [`src/protocol.rs`](src/protocol.rs) with golden JSON
tests that pin the exact bytes existing clients send and expect.

## Configuration

Every flag has an environment variable. For the database, bind address, size
limits, public URL and the older token settings, each `RVAULT_SYNC_*` variable
falls back to `RCONTACT_SYNC_*` and then `RVAULTWIKI_SYNC_*` when it is unset
(or empty), so existing environment files keep working. The
`RVAULT_SYNC_TUNNEL*` variables are new in 0.5.2 and have no older names.

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `--db` | `RVAULT_SYNC_DB` | `rvault-sync.sqlite` | SQLite database (created `0600`) |
| `--bind` | `RVAULT_SYNC_BIND` | `127.0.0.1:8787` | Listen address — keep it on loopback behind a TLS proxy |
| `--max-ciphertext-mib` | `RVAULT_SYNC_MAX_CIPHERTEXT_MIB` | `32` | Max size of one encrypted record |
| `--max-body-mib` | `RVAULT_SYNC_MAX_BODY_MIB` | `160` | Max size of one push request |
| `--token` | `RVAULT_SYNC_TOKEN` | – | Optional legacy token valid for **all** vaults (≥ 16 chars) |
| `--token-file` | `RVAULT_SYNC_TOKEN_FILE` | – | File whose first line is such a token |
| `--vault-tokens` | `RVAULT_SYNC_TOKENS` | – | Optional legacy per-vault tokens `vault_id=token,…` |
| `invite create --url` | `RVAULT_SYNC_PUBLIC_URL` | – | Public `https://` address of this server, put into invite codes (see [Inviting a remote user](#inviting-a-remote-user-one-step-invite-codes)). Only the admin commands read it; the server itself ignores it |
| `--tunnel` | `RVAULT_SYNC_TUNNEL` | off | Publish this server through an OpenTunnel reverse tunnel (Linux and macOS) |
| `--tunnel-api` | `RVAULT_SYNC_TUNNEL_API` | `https://opentunnel.xyz` | Relay API URL for a self-hosted OpenTunnel relay (`OPENTUNNEL_API` is also read) |
| `--tunnel-route` | `RVAULT_SYNC_TUNNEL_ROUTE` | random, saved | Route label in the public URL. `@` uses the tunnel hostname itself |
| `--tunnel-dir` | `RVAULT_SYNC_TUNNEL_DIR` | next to `--db` | Directory for the tunnel identity and private key |

Per-vault **database tokens** (below) are the recommended way to grant access;
env/flag tokens need a restart to change and work alongside them. Set
`RUST_LOG=debug` for more logging (tokens and contents are never logged).

## CLI reference

With no subcommand the binary serves (same as `serve`). Admin commands open the
**existing** database — `--db` / `RVAULT_SYNC_DB` (or a legacy equivalent),
else the DB line in `/etc/rvault-sync/sync.env`, `/etc/rcontact/sync.env` or
`/etc/rvaultwiki/sync.env`, else `/var/lib/rvault-sync/sync.sqlite`,
`/var/lib/rcontact/sync.sqlite` or `/var/lib/rvaultwiki/sync.sqlite` — and
refuse to create a new one, so a typo can't issue tokens into a database the
server never reads. Run them as the service user so the file keeps its owner.

```bash
S="sudo -u rvault-sync rvault-sync-server"

$S serve                                    # what systemd runs
$S admin                                    # interactive TUI (alias: tui)

$S vault list                               # VAULT_ID APP ENVELOPES DEL SIZE LAST UPDATED TOKENS NOTE
$S vault tag <vault_id> --app rVaultWiki --note "Work wiki"   # alias: vault set-meta
$S vault tag <vault_id> --note ""           # "" clears a field
$S vault delete <vault_id> --yes            # records + tokens + tag/note
$S vault wipe <vault_id>                   # purge envelopes, revoke tokens, tombstone for clients

$S token create <vault_id> --label "Laptop" [--app rContact] [--note "Family"] [--role owner|member]
$S token list [--vault <vault_id>]          # never shows token values
$S token rotate <vault_id> [--label …]      # revoke all active + issue one new
$S token revoke <token_id>

$S creator-token create [--label "Alice iPhone"] [--expires-in-days 90] [--max-vaults 10]
$S creator-token list                       # never shows token values
$S creator-token revoke <token_id>

$S invite create [--url https://sync.example.com] [--app rcontact] [--label "Brother"] [--json]

$S tunnel status                            # public reverse-tunnel URL, never the private key
```

`token create` / `token rotate` print the new token **once** on stdout (all
other output goes to stderr), so `… token create v 2>/dev/null` yields just the
token.

## Admin TUI

`rvault-sync-server admin` (or `tui`) is an SSH-friendly `ratatui` dashboard of
every vault — colour-coded **app** badge, envelope count, ciphertext size, last
sync, active tokens and note — and the selected vault's tokens.

| Key | Action |
|---|---|
| `↑↓` / `jk` | Move · `Tab` switches pane |
| `a` | New vault + token · `n` new token for the selected vault |
| `i` | New [invite code](#inviting-a-remote-user-one-step-invite-codes): fresh vault + token, shown as one string |
| `e` | Edit the selected vault's app tag and note |
| `r` | Rotate (revoke all + issue one, with confirmation) |
| `x` | Revoke the selected token (token pane, with confirmation) |
| `d` | Purge the vault — type `delete` to confirm |
| `c` | (on a new token or invite) copy it to your local clipboard via OSC 52 |
| `R` / `q` | Refresh / quit |

New tokens are shown once and wiped from memory when the popup closes. The TUI
reads the same database as the running server, so every change applies to the
next request. The terminal is always restored, even on panic.

## Inviting a remote user (one-step invite codes)

Joining someone to a vault normally means swapping a vault id one way and a
token the other. An **invite code** does it in one message: the server mints a
fresh vault and a token bound to it and wraps them, with the server URL, into
a single string:

```text
rvault-invite:v1:eyJ2IjoxLCJ1cmwiOiJodHRwczovL3N5bmMuZXhhbXBsZS5jb20iLC…
```

The person joining installs the app, sets **their own master password**,
imports their data and pastes the code into the app to join the vault
(rVaultWiki and rContact: Settings → Sync; rCamMonitor: Settings → Shared →
Join with Invite). The app adopts the invite's vault id, saves the URL and
token, and uploads their encrypted records. Shared vaults in rContact and
rCamMonitor otherwise use Settings → Shared. See [Connecting the apps](#connecting-the-apps).

```bash
# URL once per server, in /etc/rvault-sync/sync.env (chmod 600):
#   RVAULT_SYNC_PUBLIC_URL=https://sync.example.com
S="sudo -u rvault-sync rvault-sync-server"
$S invite create --app rcontact --label "Brother"
$S invite create --url https://sync.example.com --app rvaultwiki --json
```

- `--url` falls back to `RVAULT_SYNC_PUBLIC_URL` (also read from
  `/etc/rvault-sync/sync.env` and the legacy `/etc/rcontact/sync.env` /
  `/etc/rvaultwiki/sync.env` when `--db` isn't given). With neither, the
  command fails and tells you to pass `--url https://…`. URLs must be
  `https://` (`http://` only for `localhost` / `127.0.0.1`); a trailing `/` is dropped.
- `--app` (e.g. `rcontact`, `rvaultwiki`) tags the vault; `--label` becomes the
  vault note and the token label. Both are optional and omitted from the code
  when empty.
- The code alone goes to **stdout** (`--json` prints one object with `invite`,
  `url`, `vault_id`, `token_id`, `app`, `label`); guidance goes to stderr.
- In the TUI press **`i`**: confirm the URL (pre-filled from
  `RVAULT_SYNC_PUBLIC_URL`), optionally set app and label, and the code opens
  in a one-time popup where **`c`** copies it to your clipboard (OSC 52, also
  through tmux).
- The token works immediately; revoke it any time with `token revoke <token_id>`.

**Format.** `rvault-invite:v1:` + URL-safe base64 (no padding) of compact JSON
`{"v":1,"url":…,"vault_id":…,"token":…,"app":…,"label":…}`. It never contains a
password or encryption key, so the server and the invite stay zero-knowledge.
It **does** contain the bearer token, so treat it like a password: send it over
a private channel. Anyone holding it can sync that vault's (encrypted) data.

## Reverse tunnel (no public IP)

`--tunnel` / `RVAULT_SYNC_TUNNEL=1` publishes the server through
[OpenTunnel](https://opentunnel.xyz). The client is embedded: no extra daemon.
TLS terminates in this process, so the relay cannot read vault traffic. The
certificate private key stays under the data directory (`0700` / `0600`) and
is never logged. The public URL is logged at startup, shown on `/health` as
`tunnel_url`, and printed by `tunnel status`.

```bash
# /etc/rvault-sync/sync.env
RVAULT_SYNC_TUNNEL=1
# optional: RVAULT_SYNC_TUNNEL_ROUTE=sync
# optional self-hosted relay: RVAULT_SYNC_TUNNEL_API=https://tunnel.example.com
# optional: RVAULT_SYNC_TUNNEL_DIR=/var/lib/rvault-sync/opentunnel
```

Or: `rvault-sync-server --tunnel` (optional `--tunnel-route`, `--tunnel-api`,
`--tunnel-dir`). `--tunnel` on its own turns it on.

- Off by default. Linux and macOS only.
- A random route name is generated once and reused so the URL stays stable
  across restarts. Pass `--tunnel-route` for a fixed name. `@` uses the
  tunnel hostname itself. The route name is **not** authentication.
- If the relay is down, the server keeps serving on `--bind` and retries with
  backoff.
- Once the identity exists, `GET /health` includes `tunnel_url` and
  `tunnel_connected`. `tunnel status` prints the same public URL and never
  the private key.
- Once the tunnel is on, loopback is not trusted. Vault tokens still apply to
  every request. Tunnelled connections use a separate loopback listener that
  requires PROXY protocol so the visitor address is known; local `/health`
  checks on `--bind` are unchanged.
- The tunnel hostname appears in public certificate-transparency logs.
  Knowing the URL is not enough: tokens are still required.
- If you use a relay you run yourself, set `RVAULT_SYNC_TUNNEL_API` (or
  `OPENTUNNEL_API`). The hosted default is `https://opentunnel.xyz`.
- Put the tunnel URL in the apps and in `RVAULT_SYNC_PUBLIC_URL` for invites.
  Back up the `opentunnel` directory next to the database if you want the
  same hostname after a restore.

If you already have a DNS name and HTTPS, keep using that. The tunnel is for
a machine with no public address.

## Proxmox LXC + Caddy setup

The server is tiny, so an unprivileged LXC container is ideal.

1. **Create the container** (Proxmox UI → *Create CT*): Debian 12 template,
   *Unprivileged container*, 1 core, 512 MB RAM, 4 GB disk. If you will use
   your own domain, give it a DNS name such as `sync.example.com` with ports
   80/443 forwarded to it. If the machine has no public IP, skip that and use
   the [reverse tunnel](#reverse-tunnel-no-public-ip) instead.
2. **Inside the container** (`pct enter <id>`):

   ```bash
   apt update && apt install -y curl ca-certificates jq caddy
   ARCH=$(uname -m)   # x86_64 or aarch64
   curl -fsSLO https://github.com/mjoconr/rVaultSync/releases/latest/download/rvault-sync-server-${ARCH}-unknown-linux-gnu.tar.gz
   curl -fsSLO https://github.com/mjoconr/rVaultSync/releases/latest/download/SHA256SUMS
   sha256sum --ignore-missing -c SHA256SUMS
   tar xzf rvault-sync-server-${ARCH}-unknown-linux-gnu.tar.gz
   cd rvault-sync-server-${ARCH}-unknown-linux-gnu

   install -m 0755 rvault-sync-server /usr/local/bin/
   useradd --system --home /var/lib/rvault-sync --shell /usr/sbin/nologin rvault-sync
   install -d -m 0750 /etc/rvault-sync
   install -m 0644 deploy/systemd/rvault-sync-server.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now rvault-sync-server
   curl -s http://127.0.0.1:8787/health
   ```

   The unit creates `/var/lib/rvault-sync` (`0700`) and runs as the dedicated
   `rvault-sync` user with `ProtectSystem=strict`, no capabilities, a
   syscall filter and `UMask=0077`; the database stays `0600`. Optional
   overrides go in `/etc/rvault-sync/sync.env` (`chmod 600`), e.g.
   `RVAULT_SYNC_MAX_BODY_MIB=256`.
3. **HTTPS:** copy [`deploy/Caddyfile.example`](deploy/Caddyfile.example) to
   `/etc/caddy/Caddyfile`, replace `sync.example.com`, and
   `systemctl reload caddy`. Caddy gets and renews the certificate itself.
   (If the container is only reached over your LAN or Tailscale, or through
   the reverse tunnel, you can skip Caddy.)
4. **Issue tokens:**
   `sudo -u rvault-sync rvault-sync-server token create <vault_id> --app rContact --label "Laptop"`,
   then paste the server URL `https://sync.example.com` and the token into the
   app (see [Connecting the apps](#connecting-the-apps)).
5. **Back up** `/var/lib/rvault-sync/` as described in [Backups](#backups).

One instance can serve every app. If you prefer separate instances per domain,
run additional units with their own `--db`/`--bind` and add a Caddy block per
domain.

## macOS

Each release ships Developer ID **signed and notarized** `rvault-sync-server`
builds for Apple Silicon (`aarch64-apple-darwin`) and Intel
(`x86_64-apple-darwin`). [`deploy/macos/install.sh`](deploy/macos/install.sh)
installs the server as a per-user **launchd** agent, so it starts at login and
restarts if it stops — no `sudo` needed. The installer is fail-closed: before
installing it requires `codesign --verify --strict` to pass and the binary to be
signed by a `Developer ID Application` certificate with Team ID `D4M4UVCKA6`;
anything else aborts the install.

**Install (or update — safe to re-run):**

```bash
curl -fsSL https://raw.githubusercontent.com/mjoconr/rVaultSync/main/deploy/macos/install.sh | bash
# or, from a downloaded release tarball:
bash deploy/macos/install.sh
```

The installer picks the right build, checks its SHA-256 against `SHA256SUMS`,
installs `rvault-sync-server` and a `rvault-sync` helper into `~/.local/bin`,
creates `~/Library/Application Support/rvault-sync/` (`0700`) with a starter
`sync.env` (kept as-is on updates) and the database, and loads
`~/Library/LaunchAgents/io.github.mjoconr.rvault-sync-server.plist`. If an
update fails its `/health` check it rolls back to the previous binary.

**Run it, check it, manage it:**

```bash
rvault-sync status                 # version, launchd state, /health
rvault-sync logs                   # ~/Library/Logs/rvault-sync-server.log (-f to follow)
rvault-sync restart                # after editing ~/Library/Application Support/rvault-sync/sync.env
rvault-sync stop                   # stays stopped until: rvault-sync start (or next login)
rvault-sync update                 # latest release, checksum-verified
rvault-sync vault list             # admin commands use the database in sync.env
rvault-sync token create <vault_id> --app rContact --label "Laptop"
rvault-sync admin                  # interactive TUI
rvault-sync uninstall              # removes agent + binaries, keeps the database (--purge deletes it)
```

(`~/.local/bin/rvault-sync …`, or `deploy/macos/uninstall.sh`, if it is not on
your `PATH`.) The server listens on `127.0.0.1:8787` by default, which is fine
for apps on the same Mac; change `RVAULT_SYNC_BIND` in `sync.env` to reach it
from other devices on your LAN or Tailscale, or put a TLS proxy in front.

**Foreground, for a quick test** (no install, Ctrl-C stops it):

```bash
tar xzf rvault-sync-server-aarch64-apple-darwin.tar.gz   # or …-x86_64-apple-darwin
cd rvault-sync-server-aarch64-apple-darwin
./rvault-sync-server --db ./sync.sqlite --bind 127.0.0.1:8787
```

## Automatic updates

[`deploy/update.sh`](deploy/update.sh) checks the latest published release of
`mjoconr/rVaultSync`, downloads the tarball for this machine's architecture
plus `SHA256SUMS`, verifies the checksum **and** the signed GitHub
build-provenance attestation (`gh attestation verify`; the GitHub CLI `gh` is
required and the check is fail-closed: a missing `gh` or a failed verification
aborts the update without installing anything — sign `gh` in with
`gh auth login` or provide `GH_TOKEN` for unattended runs), checks the new binary runs and reports the expected version,
swaps it in atomically, restarts the service and checks `/health` —
**rolling back automatically** if the check fails.

```bash
install -m 0755 deploy/update.sh /usr/local/sbin/rvault-sync-update.sh
install -m 0644 deploy/systemd/rvault-sync-updater.service \
                deploy/systemd/rvault-sync-updater.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rvault-sync-updater.timer

/usr/local/sbin/rvault-sync-update.sh --dry-run    # check without installing
systemctl start rvault-sync-updater.service        # update now
journalctl -u rvault-sync-updater                  # what happened
```

The timer runs daily with up to 2 h random delay. Overrides
(`RVAULT_SYNC_UPDATE_BIN`, `_SERVICE`, `_HEALTH_URL`, …) can go in
`/etc/rvault-sync/update.env`.

## Backups

Back up the data directory (`/var/lib/rvault-sync/` on Linux,
`~/Library/Application Support/rvault-sync/` on a Mac). It holds encrypted
records and token hashes. If the reverse tunnel is on, also keep the
`opentunnel` directory next to the database so a restore keeps the same
public URL.

Use your normal backup job, or
`sqlite3 sync.sqlite ".backup …"`. Stop the service if you copy the live
`sync.sqlite` files by hand.

## Troubleshooting

- **`/health` does not answer.** Check `systemctl status rvault-sync-server`
  (or `rvault-sync status` on a Mac) and the logs.
- **The app is offline.** The address must be `https://` unless the server is
  on localhost, a LAN or Tailscale. Confirm the proxy forwards to
  `127.0.0.1:8787`, or that `tunnel status` / `/health` shows the tunnel URL.
- **401 / unauthorized.** The token is missing, wrong, or for another vault.
  Create a new token and enter it in the right settings screen
  ([Connecting the apps](#connecting-the-apps)).
- **403 `token_revoked`.** That token was revoked. Issue a new one.
- **410 `vault_wiped`.** The shared vault was wiped; the app should delete its
  local copy.
- **Admin command says the database does not exist.** Pass `--db` or run as
  the service user so it finds `/var/lib/rvault-sync/sync.sqlite`.
- **Upload too large.** Raise `RVAULT_SYNC_MAX_CIPHERTEXT_MIB` /
  `RVAULT_SYNC_MAX_BODY_MIB` and the proxy body limit, then restart.
- **`invite create` asks for a URL.** Set `RVAULT_SYNC_PUBLIC_URL` to the
  public `https://` address, including the tunnel URL if that is how devices
  connect.

More: [manual troubleshooting](https://mjoconr.github.io/rVaultSync/troubleshooting.html).

## Upgrading in place from rcontact-sync-server

rVaultSync reads an `rcontact-sync-server` v0.3.x (or `rvaultwiki-sync-server`)
database as-is: same `envelopes` and `vault_tokens` tables, same token hashes,
same sequence numbers. On first open it **adds** `vault_meta`, a `role` column
on `vault_tokens` (existing tokens become **owner**), and tables for creator
tokens and member invites. Clients need no changes and keep their tokens.

**Option A — swap the binary, keep everything else** (quickest):

```bash
systemctl disable --now rcontact-sync-update.timer      # stop the old updater
install -m 0755 rvault-sync-server /usr/local/bin/
cp -p /var/lib/rcontact/sync.sqlite /var/lib/rcontact/sync.sqlite.bak-$(date +%F)
systemctl edit rcontact-sync-server                     # add the two lines below
#   [Service]
#   ExecStart=
#   ExecStart=/usr/local/bin/rvault-sync-server serve
systemctl restart rcontact-sync-server
curl -s http://127.0.0.1:8787/health                    # "service":"rvault-sync-server"
sudo -u rcontact rvault-sync-server vault list          # finds /etc/rcontact/sync.env
sudo -u rcontact rvault-sync-server vault tag <vault_id> --app rContact
```

`/etc/rcontact/sync.env` (`RCONTACT_SYNC_DB`, `RCONTACT_SYNC_BIND`, any
`RCONTACT_SYNC_TOKEN(S)`) is honoured unchanged. Note the defaults are now
32 MiB / 160 MiB instead of 4 MiB / 64 MiB; set
`RVAULT_SYNC_MAX_CIPHERTEXT_MIB` / `RVAULT_SYNC_MAX_BODY_MIB` to keep the old
ceilings, and raise Caddy's `request_body max_size` if you set one. To use the
new updater with this layout, set `RVAULT_SYNC_UPDATE_SERVICE=rcontact-sync-server.service`
in `/etc/rvault-sync/update.env`.

**Option B — move to the new layout:** stop and disable
`rcontact-sync-server` and its update timer, copy `/var/lib/rcontact/sync.sqlite`
to `/var/lib/rvault-sync/sync.sqlite` (`chown rvault-sync:rvault-sync`,
`chmod 600`), optionally rename the variables in a new
`/etc/rvault-sync/sync.env`, then follow the [setup](#proxmox-lxc--caddy-setup)
from step 2. Keep the old database until you have confirmed every device syncs.

An `rvaultwiki-sync-server` database (default port `8788`) upgrades the same
way (its env file is `/etc/rvaultwiki/sync.env`). You can keep wiki vaults on
their own instance, or serve both apps from one rVaultSync instance.

## Client security requirements for shared vaults

Every client app (`rContact`, `rVaultWiki`, `rCamMonitor`, and others) must:

- On `token_revoked` or `vault_wiped` (HTTP or SSE): immediately lock, unlink,
  remove stored Keychain/biometric keys, and delete the local shared vault file.
- For **member** role vaults: disable bulk export (vCard/CSV/JSON/etc.), disable
  backup/save-copy, disable moving records out to another vault, and store the
  file in private app storage without exposing file paths.
- Optional offline check-in lease: if `GET /status` cannot be reached for a
  bounded period, lock the member vault until the next successful check-in.

See the [manual](https://mjoconr.github.io/rVaultSync/shared-vaults.html) for
the full shared-vault protocol.

## Security notes

- The server never sees plaintext, master passwords or vault keys. It does see
  vault/record/device ids, timestamps, sizes, deletions — and the `app`/`note`
  labels you set yourself, which are never sent to clients.
- A malicious server (or anyone holding a token) can withhold updates or
  re-serve an older genuine record version, but cannot read or forge records.
- Tokens: 256-bit random, shown once, stored as SHA-256, compared in constant
  time; `last_used_at` is recorded at most once a minute per token.
- Creator tokens provision vaults; owner tokens administer members of their
  own vault; member tokens only sync. A token for vault A cannot list or
  revoke tokens on vault B.
- Error responses are fixed strings — no paths or SQL errors leak.
- Not independently audited. `cargo audit` and strict clippy run in CI.
- With the reverse tunnel enabled, treat the public URL as reachable by anyone
  who learns it. The hostname is listed in certificate-transparency logs.
  A route name is not authentication. Tokens are still required. Loopback is
  not a trust boundary.

## Development

```bash
cargo test                                   # unit, HTTP e2e, CLI and legacy-upgrade tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo audit
```

Releases: bump `version` in `Cargo.toml`, commit, then
`git tag v0.1.0 && git push --tags`. [`release.yml`](.github/workflows/release.yml)
builds `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and the
Developer ID signed + notarized `aarch64-apple-darwin` / `x86_64-apple-darwin`
macOS tarballs on native runners, writes `SHA256SUMS`, attests build provenance and publishes the
release.

## License

[MIT](LICENSE) © 2026 Mike O'Connor
