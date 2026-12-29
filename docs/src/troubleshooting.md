# Troubleshooting

## The health check fails

```bash
curl -s http://127.0.0.1:8787/health
```

If there is no answer, check that the service is running (`systemctl status rvault-sync-server`, or `rvault-sync status` on a Mac) and look at the logs (`journalctl -u rvault-sync-server`, or `rvault-sync logs`).

## The app says it is offline or can't sync

- Check the server address in the app. It must start with `https://` unless the server is on localhost, your local network or Tailscale.
- Check that the HTTPS proxy is running and forwards to `127.0.0.1:8787`.
- If you use the reverse tunnel, check the logs for the public URL, or run `tunnel status`. The server keeps serving locally if the relay is down and retries the tunnel.
- Check that the token is still valid: `token list`. A rotated or revoked token stops working.

## "401" or unauthorized

The token is missing, wrong, revoked, or belongs to another vault. Create a new token for that vault and enter it in the app. A **403** on vault creation or membership endpoints means the token is valid but is not allowed to do that (for example a member token, or a vault token used to create a vault).

## Admin command says the database doesn't exist

Admin commands don't create a database. Check `--db` or `RVAULT_SYNC_DB`, and run the command as the service user.

## Lost a token

Tokens are shown only once. Create a new one with `token create`, or use `token rotate` to replace all tokens of a vault.

## An upload is rejected as too large

Raise `RVAULT_SYNC_MAX_CIPHERTEXT_MIB` or `RVAULT_SYNC_MAX_BODY_MIB`, and keep the proxy's body limit in step (the Caddy example uses 170 MB).

## Questions

[github.com/mjoconr/rVaultSync/issues](https://github.com/mjoconr/rVaultSync/issues)
