# Turn on the tunnel

You get a public `https://` address when the machine has no public IP.

The tunnel is off until you turn it on.

1. Turn the tunnel on. This writes the setting, restarts the sync server, and prints the public address.

```bash
sudo rvault-sync-server tunnel on
```

![Tunnel on printing the demo https address.](tunnel-1-linux.png)

```text
https://sync.abcd.example.com
```

2. Put that `https://` address in the apps.

3. Turn the tunnel off when you no longer need it. The saved identity stays, so turning it back on gives the same address.

```bash
sudo rvault-sync-server tunnel off
```

## Done

The public tunnel address is on screen.

![Tunnel status showing the demo https address.](tunnel-done-linux.png)

```text
https://sync.abcd.example.com
```

## If it goes wrong

- The command asks for sudo: run it with `sudo`.
- The address is not ready yet: wait a minute, then run `tunnel status`.
- `tunnel status` says the tunnel has never been turned on: run `sudo rvault-sync-server tunnel on`.
- Relay down: the server keeps working on the machine and retries.
- Apps offline: paste the tunnel `https://` URL, not a local address.

<details>
<summary>More detail</summary>

On a Mac installed with the installer, the same commands work without `sudo`. The settings file is `~/Library/Application Support/rvault-sync/sync.env`.

You can still turn the tunnel on by setting `RVAULT_SYNC_TUNNEL=1` in `/etc/rvault-sync/sync.env` (or the Mac settings file) and restarting the service:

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

`--tunnel` on its own is enough. `tunnel on` and `tunnel off` accept `--env-file` for a non-standard settings file, and `--no-restart` to change only the file.

The tunnel uses OpenTunnel. The helper is inside the same program. TLS ends on your machine, so the relay cannot read vault traffic.

A random route name is saved so the URL stays the same after a restart. `--tunnel-route` sets a fixed name. `@` uses the tunnel host name itself.

Once the identity exists, `/health` also shows `tunnel_url` and `tunnel_connected`. `tunnel status` never prints the private key.

`tunnel status` reads `RVAULT_SYNC_TUNNEL` in the settings file:

- Never turned on: `The tunnel is off. It has never been turned on on this server. Turn it on with: sudo rvault-sync-server tunnel on`
- Off, with a saved identity: `The tunnel is off (saved address: https://sync.abcd.example.com)`
- On: the public `https://` address

`--json` prints `state` (`never`, `off`, or `on`), `enabled`, and the saved URL when there is one.

The host name appears in public certificate logs. Knowing the URL is not enough: vault tokens are still required.

If you already have a domain and HTTPS, keep using that. The tunnel is for a machine with no public address.

Linux and macOS only. Off by default.

Back up the `opentunnel` folder next to the database if you want the same URL after a restore.

The pictures on this page use demo data. The host name is `abcd.example.com`.

</details>
