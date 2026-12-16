# Managing vaults and tokens (CLI)

Administration is done on the server itself, usually over SSH. On Linux, run the commands as the service user so the database keeps its owner:

```bash
S="sudo -u rvault-sync rvault-sync-server"
```

On a Mac installed with the installer, use `rvault-sync` instead, for example `rvault-sync vault list`.

Admin commands open the **existing** database and refuse to create a new one, so a typo can't create tokens in a database the server never reads. Without `--db`, they look at `RVAULT_SYNC_DB`, then the settings files in `/etc/rvault-sync`, `/etc/rcontact` or `/etc/rvaultwiki`, then the default database locations.

## Vaults

```bash
$S vault list                               # id, app, records, size, last update, tokens, note
$S vault tag <vault_id> --app rContact --note "Family"   # alias: vault set-meta
$S vault tag <vault_id> --note ""           # "" clears a field
$S vault delete <vault_id> --yes            # deletes the vault's records, tokens and tag/note
```

The app tag and note are labels for you only. They are never sent to the apps.

## Tokens

Each device or person that syncs a vault needs a token for that vault.

```bash
$S token create <vault_id> --label "Laptop" --app rContact
$S token list [--vault <vault_id>]          # never shows token values
$S token rotate <vault_id> [--label …]      # revokes all active tokens and issues one new one
$S token revoke <token_id>
```

- `token create` and `token rotate` print the new token **once**. Copy it then; it can't be shown again. Add `2>/dev/null` to get only the token.
- The **Vault ID** is shown in the app under **Settings → Sync**. If the vault does not exist on the server yet, creating a token for that id is how it starts.
- Changes apply to the next request, without restarting the server.
- Rotating tokens disconnects every device that used an old token until it is given the new one.
