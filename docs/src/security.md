# Keep the sync server safe

You get a short check that tokens stay hidden and each vault stays separate.

1. List tokens. Secrets must not appear.

```bash
sudo -u rvault-sync rvault-sync-server token list
```

![Token list showing ACTIVE status and no secret values.](security-1-linux.png)

```text
TOKEN ID          VAULT ID                               ROLE     LABEL                STATUS
9e35c000b7611679  family-contacts                        owner    Laptop               ACTIVE
```

2. List vaults and confirm each vault has its own tokens.

```bash
sudo -u rvault-sync rvault-sync-server vault list
```

![Vault list with the TOKENS column highlighted.](security-done-linux.png)

## Done

The token list shows status only. No token secret is printed.

![Vault list used as the safety check.](security-done-linux.png)

## If it goes wrong

- A token leaked: `token revoke` that token id, then make a new one.
- A device should lose access: revoke its token.
- A shared vault must disappear: `vault wipe` that vault id.

<details>
<summary>More detail</summary>

The sync server never sees unlocked records, **master passwords**, or vault keys.

It does see ids, times, sizes, and the labels you type.

Tokens are random, shown once, and stored only as hashes.

A token for one vault cannot open another vault.

Use HTTPS in front of the server, except on the same machine, a local network, or Tailscale.

If the tunnel is on, treat the public URL as reachable by anyone who learns it. Tokens are still required.

rVaultSync has not had an independent security audit.

Write the master password on the app **recovery sheet**. This server cannot recover it.

</details>
