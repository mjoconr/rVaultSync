# See your vaults

You get a list of every vault on this sync server, with its app label and token count.

1. List the vaults.

```bash
sudo -u rvault-sync rvault-sync-server vault list
```

![Vault list with family-contacts highlighted.](cli-1-linux.png)

```text
VAULT_ID                               APP          ENVELOPES    DEL       SIZE  LAST UPDATED          TOKENS  NOTE
family-contacts                        rContact             0      0        0 B  -                          1  Family contacts
work-wiki                              rVaultWiki           0      0        0 B  -                          1  Work wiki
yard-cameras                           rCamMonitor          0      0        0 B  -                          1  Yard cameras
```

2. List the tokens. The list never shows the secret token.

```bash
sudo -u rvault-sync rvault-sync-server token list
```

![Token list with the TOKEN ID heading highlighted.](cli-2-linux.png)

```text
TOKEN ID          VAULT ID                               ROLE     LABEL                CREATED               LAST USED             STATUS
b6dd898b91f9da0e  family-contacts                        owner    Laptop               2026-12-30 01:47 UTC  -                     ACTIVE
```

3. Give a vault a short note.

```bash
sudo -u rvault-sync rvault-sync-server vault tag family-contacts --app rContact --note "Family contacts"
```

![Tag command confirming the family-contacts note.](cli-3-linux.png)

```text
vault family-contacts: app "rContact", note "Family contacts"
```

4. Or open the same list on the admin screen.

```bash
sudo -u rvault-sync rvault-sync-server admin
```

![Admin screen listing the demo vaults.](cli-4-terminal.png)

## Done

The vault list is on screen.

![Vault list with work-wiki highlighted.](cli-done-linux.png)

## If it goes wrong

- Database missing: pass `--db` or run as the service user.
- Empty list: make a token first with `token create`.
- Token lost: make a new one. Old tokens cannot be shown again.

<details>
<summary>More detail</summary>

On a Mac installed with the installer, use `rvault-sync vault list`.

`token create` prints the new token once. Add `2>/dev/null` if you want only the token.

New tokens are **owner** tokens unless you pass `--role member`. Owner tokens can invite members. Member tokens can only sync.

`token rotate` cancels every token on that vault and prints one new token.

`token revoke <token_id>` stops one device.

`vault wipe <vault_id>` clears the server copy and tells apps the shared vault is gone.

`bundle list` shows invite bundles and their state. The list never prints `server_secret` or ciphertext. `bundle revoke <bundle_id>` closes one bundle and revokes its unredeemed inner member invites.

App labels and notes stay on the server. They are never sent to the apps.

To turn the reverse tunnel on or off: `sudo rvault-sync-server tunnel on` and `sudo rvault-sync-server tunnel off`. `tunnel status` says whether the tunnel is on in the settings file, and prints the saved public URL when there is one. See [Turn on the tunnel](tunnel.md).

</details>
