# Create an invite code

You get one invite code that holds the server address, a new vault, and a token.

1. Make the invite. Use your public address.

```bash
sudo -u rvault-sync rvault-sync-server invite create --url https://sync.example.com --app rcontact --label "Guest"
```

![Invite output with the invite code highlighted.](invites-1-linux.png)

```text
New invite for vault 54dac6a3-d3c4-4e47-b905-b1603b9eb8c6:
  server   https://sync.example.com
  token id 85d1c3d513cc25fb
  app      rcontact
  label    Guest

rvault-invite:v1:EXAMPLE_INVITE_CODE
```

2. If you forget the URL, the command tells you.

```bash
sudo -u rvault-sync rvault-sync-server invite create --app rcontact
```

![Error asking for a server URL.](invites-2-linux.png)

```text
error: no server URL: pass --url https://sync.example.com or set RVAULT_SYNC_PUBLIC_URL
```

3. Or press **i** on the admin screen.

```bash
sudo -u rvault-sync rvault-sync-server admin
```

![Admin screen invite form with New invite highlighted.](invites-3-terminal.png)

## Done

The invite code is ready to send on a private channel.

![Invite output showing the demo server URL.](invites-done-linux.png)

## If it goes wrong

- No URL: set `RVAULT_SYNC_PUBLIC_URL=https://sync.example.com`.
- The other person cannot join: send the code again; it holds the token.
- Need to cancel it: `token revoke` with the token id from the invite output.

<details>
<summary>More detail</summary>

The person joining installs the app, sets **their own master password**, and pastes the code. See [Connecting the apps](apps.md).

The code never holds a password or vault key. It **does** hold the token, so send it like a password.

`--app` and `--label` are optional. `--json` prints the code plus the vault id and token id.

This admin invite is not the same as a member invite made by a vault owner in the app. See [Make a shared vault creator token](shared-vaults.md).

The pictures replace the real invite code with `rvault-invite:v1:EXAMPLE_INVITE_CODE`.

</details>
