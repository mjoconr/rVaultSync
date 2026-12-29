# Reverse tunnel (no public IP)

By default the server only listens on the address you bind, usually `127.0.0.1:8787`. To reach it from the internet you normally need a public IP, port forwarding, or a VPN.

An optional **reverse tunnel** publishes the server through [OpenTunnel](https://opentunnel.xyz) instead. The server opens an outbound connection to a relay. Visitors use an `https://` URL. TLS ends on your machine: the relay only reads the hostname in the TLS handshake and cannot see vault traffic or the certificate private key.

This is **off** unless you turn it on. Linux and macOS only.

## Turn it on

In `/etc/rvault-sync/sync.env` (or the Mac settings file):

```bash
RVAULT_SYNC_TUNNEL=1
# Optional. Default is a random 16-character name, saved so the URL stays the same after a restart.
# RVAULT_SYNC_TUNNEL_ROUTE=sync
# Optional. Point at a relay you run yourself:
# RVAULT_SYNC_TUNNEL_API=https://tunnel.example.com
```

Or on the command line:

```bash
rvault-sync-server --db ./sync.sqlite --tunnel
rvault-sync-server --tunnel --tunnel-route sync --tunnel-api https://tunnel.example.com
```

Restart the service after changing settings. The server logs the public URL at startup, for example `https://sync.abcd1234efgh5678.example`. The same URL is on `GET /health` as `tunnel_url` once the identity exists, and:

```bash
sudo -u rvault-sync rvault-sync-server tunnel status
```

Put that URL in the apps and, if you use invite codes, in `RVAULT_SYNC_PUBLIC_URL`.

The identity, certificate and private key live in an `opentunnel` directory next to the database (`/var/lib/rvault-sync/opentunnel` on a typical Linux install). Directories are `0700` and secret files are `0600`. The private key is never logged.

If the relay is down, the server keeps serving on `--bind` and retries the tunnel with backoff. Stopping the service closes the tunnel.

## Self-hosted relay

Set `RVAULT_SYNC_TUNNEL_API` (or `OPENTUNNEL_API`) to your relay's API URL. The hosted default is `https://opentunnel.xyz`. See the OpenTunnel documentation for running a relay.

## Security

- A route name is **not** a password. Anyone who has the URL can reach the server. Every vault request still needs its Bearer token.
- Once the tunnel is on, a request that arrives on the machine itself is not treated as trusted. There is no admin shortcut for localhost, and `Host` or `X-Forwarded-*` headers from the visitor are ignored for access control.
- Tunnelled connections use a separate loopback listener that requires the PROXY protocol, so the visitor's address is known. The normal `--bind` listener is unchanged, so local health checks keep working.
- The tunnel hostname is published in **certificate-transparency logs**. Treat the hostname as public. The random route label is not listed there, but it is still not authentication.
- OpenTunnel supports Linux and macOS only.

## What this does not replace

A tunnel is for reaching a machine that has no public address. If you already have a DNS name and HTTPS (Caddy or similar), keep using that.
