# Reaching the server

By default the server listens on `127.0.0.1:8787` — only on the machine itself. Apps on that same machine can use `http://127.0.0.1:8787`. Other devices need an **HTTPS** address. Apps refuse plain `http://` except for localhost, local network addresses and Tailscale addresses.

Pick **one** of these:

| Situation | What to use |
|---|---|
| You have a domain name and can forward ports 80 and 443 | A reverse proxy such as Caddy (below) |
| The machine has no public IP, or you cannot forward ports | The optional [OpenTunnel reverse tunnel](tunnel.md) |
| Only devices on your LAN or Tailscale need to sync | You can bind to that network and skip both, if the apps accept the address |

## Reverse proxy with your own domain and TLS

This is the usual setup when the server has a public name such as `sync.example.com`.

1. Point DNS for `sync.example.com` at the machine (or at the router that forwards ports 80 and 443).
2. Keep rVaultSync on loopback (`RVAULT_SYNC_BIND=127.0.0.1:8787`).
3. Put Caddy (or nginx) in front so visitors talk HTTPS to the proxy, and the proxy talks HTTP to the server.

Copy [`deploy/Caddyfile.example`](https://github.com/mjoconr/rVaultSync/blob/main/deploy/Caddyfile.example) to `/etc/caddy/Caddyfile`, replace `sync.example.com` with your name, and run `systemctl reload caddy`. Caddy gets and renews the certificate itself.

The example also:

- raises the request body limit to 170 MB so it stays above the default 160 MiB upload ceiling
- streams live-update connections without extra proxy settings
- sets a few security headers

Then put `https://sync.example.com` in the apps, and in `RVAULT_SYNC_PUBLIC_URL` if you create [invite codes](invites.md).

If you prefer separate instances per domain, run additional units with their own `--db` / `--bind` and add one Caddy block per domain.

## Reverse tunnel (no public IP)

If you cannot give the machine a public address, turn on the optional OpenTunnel reverse tunnel. The server opens an outbound connection to a relay. Visitors use a stable `https://` URL. TLS ends on your machine, so the relay cannot read vault traffic.

The tunnel is **off** unless you set `--tunnel` or `RVAULT_SYNC_TUNNEL=1`. Full steps, a self-hosted relay, `/health`, `tunnel status` and the security notes are on [Reverse tunnel](tunnel.md).

A tunnel is for reaching a machine that has no public address. If you already have a DNS name and HTTPS, keep using that.

## After it is reachable

Create a token and enter the public URL in the app. See [Connecting the apps](apps.md).
