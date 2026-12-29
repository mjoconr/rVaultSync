# Open the admin screen

You get a full-screen list of vaults and tokens that you can use over SSH.

1. Open the admin screen.

```bash
sudo -u rvault-sync rvault-sync-server admin
```

![Admin screen with the Vaults pane highlighted.](tui-1-terminal.png)

2. Press **i** to start an invite code.

![Invite form with the server URL filled in.](tui-2-terminal.png)

3. Press **n** to make a new token for the selected vault.

![New token form on the admin screen.](tui-3-terminal.png)

## Done

The vault list is still on screen after a refresh.

![Admin screen showing the demo vaults.](tui-done-terminal.png)

## If it goes wrong

- Blank or broken screen: press **q**, then open it again.
- Database missing: run the command as the service user.
- Need a key list: the top line shows the keys.

<details>
<summary>More detail</summary>

| Key | What it does |
|---|---|
| **↑ ↓** or **j k** | Move |
| **Tab** | Switch pane |
| **a** | New vault and token |
| **n** | New token for this vault |
| **i** | New invite code |
| **e** | Edit app tag and note |
| **r** | Replace all tokens on this vault |
| **x** | Cancel the selected token |
| **d** | Delete the vault; type `delete` to confirm |
| **c** | Copy a new token or invite |
| **R** | Refresh |
| **q** | Quit |

New tokens are shown once. Changes apply to the next app request. No restart is needed.

On a Mac, `rvault-sync admin` opens the same screen.

</details>
