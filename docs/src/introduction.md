# What is rVaultSync?

**rVaultSync** (`rvault-sync-server`) is one tiny, self-hosted sync server for vault apps such as [rContact](https://mjoconr.github.io/rContact/). You run it on your own machine or server, and your devices sync their vaults through it.

It is **zero-knowledge**: the apps encrypt everything on the device, and the server only stores and hands back encrypted data. Even if the server or its disk were copied, it would reveal nothing but encrypted records, record ids, timestamps, device ids and sizes. It never sees your master password or your contacts.

- **One small program** with one SQLite database. It can serve any number of vaults.
- **App labels.** Each vault can be tagged with an app name and a note, so you can tell vaults apart. These labels are only for the administrator.
- **Per-vault tokens.** Each vault has its own access tokens. You can create, rotate and revoke them while the server runs.
- **No web admin page.** Vaults and tokens are managed over SSH with commands or an interactive terminal screen.
- **Invite codes** let you add someone to a new vault with a single code.
- **Creator tokens** let a trusted device create a vault and invite members, without an administrator minting a code for every share. See [Shared vaults](shared-vaults.md).

If you only use rContact on one device and don't sync, you don't need rVaultSync.

## Who this manual is for

The first pages explain installing and running the server in plain steps. The last page is for developers who want the protocol details.
