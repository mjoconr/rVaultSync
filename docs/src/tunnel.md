# Reverse tunnel (no public IP)

By default the server only listens on the address you bind, usually `127.0.0.1:8787`. To reach it from the internet you normally need a public IP, port forwarding, or a VPN. See [Reaching the server](expose.md) if you already have a domain and TLS.

An optional **reverse tunnel** publishes the server through [OpenTunnel](https://opentunnel.xyz) instead. The client is embedded: there is no extra daemon. The server opens an outbound connection to a relay. Visitors use an `https://` URL. TLS ends on your machine: the relay only reads the hostname in the TLS handshake and cannot see vault traffic or the certificate private key.

This is **off** unless you turn it on. Linux and macOS only.

## Turn it on

In `/etc/rvault-sync/sync.env` (or the Mac settings file):

```bash
RVAULT_SYNC_TUNNEL=1
# Optional. Default is a random 16-character name, saved so the URL stays the same after a restart.
# RVAULT_SYNC_TUNNEL_ROUTE=sync
# Optional. Point at a relay you run yourself:
# RVAULT_SYNC_TUNNEL_API=https://tunnel.example.com
# Optional. Default is an opentunnel directory next to the database:
# RVAULT_SYNC_TUNNEL_DIR=/var/lib/rvault-sync/opentunnel
```

Or on the command line:

```bash
rvault-sync-server --db ./sync.sqlite --tunnel
rvault-sync-server --tunnel --tunnel-route sync --tunnel-api https://tunnel.example.com
```

`--tunnel` on its own is enough. The matching environment variables are `RVAULT_SYNC_TUNNEL`, `RVAULT_SYNC_TUNNEL_API`, `RVAULT_SYNC_TUNNEL_ROUTE` and `RVAULT_SYNC_TUNNEL_DIR`.

Restart the service after changing settings.

## Stable URL, `/health` and `tunnel status`

A random route name is generated once and reused, so the public URL stays the same across restarts. Pass `--tunnel-route` (or `RVAULT_SYNC_TUNNEL_ROUTE`) for a fixed name. `@` uses the tunnel hostname itself, with no extra label.

The server logs the public URL at startup, for example `https://sync.abcd1234efgh5678.example`.

Once the identity exists, `GET /health` includes it:

```bash
curl -s http://127.0.0.1:8787/health
# {"status":"ok","service":"rvault-sync-server","version":"0.5.2",
#  "tunnel_url":"https://sync.abcd1234efgh5678.example","tunnel_connected":true}
```

`tunnel_connected` is `true` while the relay connection is up. Local `/health` on `--bind` still works if the relay is down.

Print the saved public URL (never the private key):

```bash
sudo -u rvault-sync rvault-sync-server tunnel status
```

The URL is printed on stdout. Hostname, route and identity directory go to stderr, with a reminder that the route name is not authentication.

Put that URL in the apps and, if you use invite codes, in `RVAULT_SYNC_PUBLIC_URL`.

The identity, certificate and private key live in an `opentunnel` directory next to the database (`/var/lib/rvault-sync/opentunnel` on a typical Linux install). Directories are `0700` and secret files are `0600`. The private key is never logged. Back this directory up with the database if you want the same hostname after a restore.

If the relay is down, the server keeps serving on `--bind` and retries the tunnel with backoff (from 1 second up to 60 seconds). Stopping the service closes the tunnel.

## Self-hosted relay

Set `RVAULT_SYNC_TUNNEL_API` (or `--tunnel-api`) to your relay's API URL. If that is unset, `OPENTUNNEL_API` is read. The hosted default is `https://opentunnel.xyz`. See the OpenTunnel documentation for running a relay.

## Security

- The tunnel **hostname shows up in certificate-transparency logs**. Treat the hostname as public.
- A **route name is not authentication**. Anyone who has the URL can reach the server.
- **Tokens are still required** on every vault request. Knowing the URL is not enough to sync a vault.
- Once the tunnel is on, a request that arrives on the machine itself is not treated as trusted. There is no admin shortcut for localhost, and `Host` or `X-Forwarded-*` headers from the visitor are ignored for access control.
- Tunnelled connections use a separate loopback listener that requires the PROXY protocol, so the visitor's address is known. The normal `--bind` listener is unchanged, so local health checks keep working.
- OpenTunnel supports Linux and macOS only.

## What this does not replace

A tunnel is for reaching a machine that has no public address. If you already have a DNS name and HTTPS (Caddy or similar), keep using that.
