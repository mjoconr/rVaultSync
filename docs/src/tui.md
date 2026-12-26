# Admin terminal UI

```bash
sudo -u rvault-sync rvault-sync-server admin     # alias: tui
```

This opens an interactive screen, suitable for SSH, showing every vault with its app label, number of records, size, last sync, active tokens and note, plus the tokens of the selected vault (including each token's owner or member role).

| Key | Action |
|---|---|
| **↑ ↓** or **j k** | Move; **Tab** switches between the vault and token panes |
| **a** | New vault and token |
| **n** | New token for the selected vault |
| **i** | New [invite code](invites.md) |
| **e** | Edit the selected vault's app tag and note |
| **r** | Rotate tokens (revoke all and issue one), with confirmation |
| **x** | Revoke the selected token (in the token pane), with confirmation |
| **d** | Delete the vault; type `delete` to confirm |
| **c** | Copy a new token or invite to your clipboard |
| **R** | Refresh |
| **q** | Quit |

New tokens are shown once and cleared when the popup closes. Enter a token or invite in the app's sync settings for that vault (see [Connecting apps](running.md#connecting-apps)). Changes apply to the next request of the running server.
