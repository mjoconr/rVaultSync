# Turn on the tunnel

You get a public `https://` address when the machine has no public IP.

The tunnel is off until you turn it on.

1. See that no tunnel address is saved yet.

```bash
sudo -u rvault-sync rvault-sync-server tunnel status
```

![Tunnel status saying there is no tunnel identity yet.](tunnel-1-linux.png)

```text
error: no tunnel identity in demo-run/opentunnel — start the server once with --tunnel
```

2. Turn the tunnel on in the settings file, then restart the sync server.

```bash
# in /etc/rvault-sync/sync.env
RVAULT_SYNC_TUNNEL=1
```

3. Start the server once with the tunnel on, then print the public URL.

```bash
sudo -u rvault-sync rvault-sync-server tunnel status
```

## Done

The local health check still works while the tunnel is off or starting.

![Health check while the tunnel is not yet on.](tunnel-done-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.2"}
```

## If it goes wrong

- Still no URL: confirm `RVAULT_SYNC_TUNNEL=1` and restart.
- Relay down: the server keeps working on the machine and retries.
- Apps offline: paste the tunnel `https://` URL, not a local address.

<details>
<summary>More detail</summary>

The tunnel uses OpenTunnel. The helper is inside the same program. TLS ends on your machine, so the relay cannot read vault traffic.

A random route name is saved so the URL stays the same after a restart. `--tunnel-route` sets a fixed name. `@` uses the tunnel host name itself.

Once the identity exists, `/health` also shows `tunnel_url` and `tunnel_connected`. `tunnel status` prints the public URL and never the private key.

The host name appears in public certificate logs. Knowing the URL is not enough: vault tokens are still required.

If you already have a domain and HTTPS, keep using that. The tunnel is for a machine with no public address.

Linux and macOS only. Off by default.

Back up the `opentunnel` folder next to the database if you want the same URL after a restore.

The pictures on this page show a demo server with the tunnel still off, so no real tunnel host name is published.

</details>
