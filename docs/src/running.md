# Check the sync server is running

You get a clear yes or no: the sync server is up.

1. Ask the health page.

```bash
curl -s http://127.0.0.1:8787/health
```

![Health check with status ok highlighted.](running-1-linux.png)

```text
{"service":"rvault-sync-server","status":"ok","version":"0.5.3"}
```

2. Check the installed version.

```bash
rvault-sync-server --version
```

![Version output rvault-sync-server 0.5.3.](running-done-linux.png)

```text
rvault-sync-server 0.5.3
```

## Done

You should see `"status":"ok"` and the version you installed.

![Health check showing the sync server is ok.](running-1-linux.png)

## If it goes wrong

- No answer: on Linux run `systemctl status rvault-sync-server`.
- On a Mac run `rvault-sync status`.
- Wrong version: replace the program, then restart it.

<details>
<summary>More detail</summary>

With no extra word, the program serves. `Ctrl-C` stops a foreground run.

On Linux the service name is `rvault-sync-server`. Logs: `journalctl -u rvault-sync-server -f`.

Until you make a token, every vault request is refused. See [See your vaults](cli.md).

Apps should use HTTPS, except on the same machine, a local network, or Tailscale. See [Give the sync server a public address](expose.md).

</details>
