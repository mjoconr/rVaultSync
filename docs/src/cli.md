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
$S vault wipe <vault_id>                   # purge envelopes, revoke tokens, leave a wipe tombstone
```

`vault wipe` is the administrator equivalent of the owner's `DELETE /v1/vaults/{vault_id}`. Clients that still hold a token for that vault then receive **410** `vault_wiped` and must delete their local copy. `vault delete` removes the vault without that tombstone.

The app tag and note are labels for you only. They are never sent to the apps.

## Tokens

Each device or person that syncs a vault needs a token for that vault.

```bash
$S token create <vault_id> --label "Laptop" --app rContact
$S token create <vault_id> --label "Bob" --role member
$S token list [--vault <vault_id>]          # never shows token values
$S token rotate <vault_id> [--label …]      # revokes all active tokens and issues one new one
$S token revoke <token_id>
```

After `token revoke`, the next request with that token returns **403** `token_revoked`. A live `/events` stream using that token receives `event: token_revoked` and closes. Other tokens on the same vault keep working.

- `token create` and `token rotate` print the new token **once**. Copy it then; it can't be shown again. Add `2>/dev/null` to get only the token.
- New tokens are **owner** tokens unless you pass `--role member`. Owner tokens can invite members from the app; member tokens can only sync. See [Shared vaults](shared-vaults.md).
- After copying a token, enter it in the app. Main vaults: rVaultWiki, rContact and rCamMonitor **Settings → Sync**. Shared vaults in rContact and rCamMonitor: **Settings → Shared**. See [Connecting the apps](apps.md).
- The **Vault ID** is shown in the app's sync settings. If the vault does not exist on the server yet, creating a token for that id is how it starts.
- Changes apply to the next request, without restarting the server.
- Rotating tokens disconnects every device that used an old token until it is given the new one.

## Creator tokens

A creator token lets a trusted device create vaults without another SSH step:

```bash
$S creator-token create --label "Alice iPhone" [--expires-in-days 90] [--max-vaults 10]
$S creator-token list                       # never shows token values
$S creator-token revoke <token_id>
```

Give the token only to a trusted device. Use it to create a shared vault in the app (rContact and rCamMonitor: **Settings → Shared → Create Shared Vault**). Details: [Shared vaults and creator tokens](shared-vaults.md).

## Reverse tunnel

If the server was started with `--tunnel`, print the saved public URL (never the private key):

```bash
$S tunnel status
```
