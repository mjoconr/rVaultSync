# Troubleshooting

## The health check fails

```bash
curl -s http://127.0.0.1:8787/health
```

If there is no answer, check that the service is running (`systemctl status rvault-sync-server`, or `rvault-sync status` on a Mac) and look at the logs (`journalctl -u rvault-sync-server`, or `rvault-sync logs`).

A healthy reply includes `"status":"ok"` and the version, for example `"0.5.2"`.

## The app says it is offline or can't sync

- Check the server address in the app. It must start with `https://` unless the server is on localhost, your local network or Tailscale.
- Check that you entered the token in the right place: [Connecting the apps](apps.md). Main vaults use **Settings → Sync**. Shared vaults in rContact and rCamMonitor use **Settings → Shared**.
- Check that the HTTPS proxy is running and forwards to `127.0.0.1:8787`.
- If you use the reverse tunnel, check `/health` for `tunnel_url` and `tunnel_connected`, or run `tunnel status`. The server keeps serving locally if the relay is down and retries the tunnel.
- Check that the token is still valid: `token list`. A rotated or revoked token stops working.
- Confirm the **Vault ID** in the app matches the vault the token was created for.

## "401" or unauthorized

The token is missing, wrong, or belongs to another vault. Create a new token for that vault and enter it in the app.

A **403** `token_revoked` means that token was revoked. A **403** on vault creation or membership endpoints means the token is valid but is not allowed to do that (for example a member token, or a vault token used to create a vault).

A **410** `vault_wiped` means the owner or an administrator wiped that shared vault. The app should delete its local copy.

## Admin command says the database doesn't exist

Admin commands don't create a database. Check `--db` or `RVAULT_SYNC_DB`, and run the command as the service user (`sudo -u rvault-sync …` on Linux, or `rvault-sync …` on a Mac).

## Lost a token

Tokens are shown only once. Create a new one with `token create`, or use `token rotate` to replace all tokens of a vault. Then update every device that used the old token.

## An upload is rejected as too large

Raise `RVAULT_SYNC_MAX_CIPHERTEXT_MIB` or `RVAULT_SYNC_MAX_BODY_MIB`, and keep the proxy's body limit in step (the Caddy example uses 170 MB). Restart the server after changing the limits.

## The reverse tunnel has no URL

- Confirm `RVAULT_SYNC_TUNNEL=1` (or `--tunnel`) and restart the service.
- Look at the logs for `tunnel public URL` or `tunnel unavailable`.
- Run `tunnel status`. If it says there is no identity, the server has not finished a first start with the tunnel on.
- If you use a self-hosted relay, check `RVAULT_SYNC_TUNNEL_API`.

## Invite create asks for a URL

`invite create` needs `--url https://…` or `RVAULT_SYNC_PUBLIC_URL`. Use the same public address the apps use, including the tunnel URL if that is how devices reach the server. The URL must be `https://`, except `http://localhost` or `http://127.0.0.1` for testing.

## Questions

[github.com/mjoconr/rVaultSync/issues](https://github.com/mjoconr/rVaultSync/issues)
