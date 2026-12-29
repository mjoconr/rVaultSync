# Invite codes

Joining someone to a vault normally means sending a vault id one way and a token the other. An **invite code** does it in one message: the server creates a new vault and a token for it, and puts them together with the server address into one string:

```text
rvault-invite:v1:eyJ2IjoxLCJ1cmwiOiJodHRwczovL3N5bmMuZXhhbXBsZS5jb20iLC…
```

The person joining installs the app, chooses **their own master password**, adds their data, and pastes the code into the app to join the vault. In rVaultWiki and rContact that is **Settings → Sync**. In rCamMonitor that is **Settings → Shared** (**Join with Invite**). See [Connecting the apps](apps.md).

## Creating an invite

Set the public address once, in `/etc/rvault-sync/sync.env`:

```text
RVAULT_SYNC_PUBLIC_URL=https://sync.example.com
# If devices reach the server through the reverse tunnel, use that https:// URL instead.
```

Then:

```bash
sudo -u rvault-sync rvault-sync-server invite create --app rcontact --label "Guest"
sudo -u rvault-sync rvault-sync-server invite create --url https://sync.example.com --json
```

- `--url` can be given on the command line, otherwise `RVAULT_SYNC_PUBLIC_URL` is used. Without either, the command tells you to pass `--url`.
- `--app` tags the vault and `--label` becomes the vault note and token label. Both are optional.
- The code goes to standard output. `--json` prints the code together with the url, vault id and token id.
- In the [admin screen](tui.md), press **i**.

The invite never contains a password or encryption key. It **does** contain the access token, so send it privately, like a password. You can cancel it later with `token revoke <token_id>`. The token issued this way is an **owner** token for the new vault.

This administrator invite is separate from a **member invite** that a vault owner can mint from the app. See [Shared vaults](shared-vaults.md).
