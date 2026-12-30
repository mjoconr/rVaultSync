# Give the sync server a public address

You get an `https://` address the apps can use, such as `https://sync.example.com`.

1. Keep the sync server on the machine itself.

```bash
curl -s http://127.0.0.1:8787/health
```

![Local health check answering ok.](expose-done-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.4"}
```

2. Put the sample HTTPS file in front of it. Change `sync.example.com` to your name.

```bash
cat deploy/Caddyfile.example
```

![Caddy sample with sync.example.com highlighted.](expose-1-linux.png)

```text
sync.example.com {
	reverse_proxy 127.0.0.1:8787
}
```

3. Reload the HTTPS helper, then open `https://sync.example.com/health` from another device.

## Done

The local health check still answers ok.

![Health check after the public address is set.](expose-done-linux.png)

## If it goes wrong

- No public address: use [Turn on the tunnel](tunnel.md).
- The app says offline: the address must start with `https://`.
- Certificate errors: wait for the HTTPS helper to finish, then retry.

<details>
<summary>More detail</summary>

Pick one path:

- You have a domain and can open ports 80 and 443: use Caddy or nginx.
- The machine has no public address: use the tunnel.
- Only devices on your LAN or Tailscale need sync: you may skip both, if the apps accept that address.

Copy `deploy/Caddyfile.example` to `/etc/caddy/Caddyfile`. Caddy gets the certificate for you.

Then put the public URL in the apps, and in `RVAULT_SYNC_PUBLIC_URL` if you make invite codes.

</details>
