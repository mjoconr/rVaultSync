# Connecting the apps

The server never sees your master password. Each device still needs:

1. The **server address** (for example `https://sync.example.com`, or the tunnel URL).
2. A **vault token** (or an invite code that already contains the address, vault id and token).
3. The vault's **master password**, which stays on the device.

The **Vault ID** shown in the app is the id the server uses for that vault. If the vault does not exist on the server yet, creating a token for that id is how it starts. See [Managing vaults and tokens](cli.md).

Tokens are shown **once**. Copy them then. Treat them like passwords.

## Where to enter each secret

These paths match the hints the server prints when it issues a token or invite.

| What you have | rVaultWiki | rContact | rCamMonitor |
|---|---|---|---|
| Main vault token and server URL | **Settings → Sync** | **Settings → Sync** | **Settings → Sync** |
| Shared vault token | — | **Settings → Shared** | **Settings → Shared** |
| Creator token | — | **Settings → Shared → Create Shared Vault** | **Settings → Shared → Create Shared Vault** |
| Administrator invite code (`rvault-invite:v1:…`) | **Settings → Sync** | **Settings → Sync** | **Settings → Shared** |

rVaultWiki and rContact also have **Settings → Sync → Use an Invite Code**. rCamMonitor's shared-vault join screen is **Settings → Shared → Join with Invite**.

A **member invite** minted by a vault owner (`rvault-join:v1:…`) is a different code. In rContact and rCamMonitor, join with **Settings → Shared → Join with Invite**. See [Shared vaults](shared-vaults.md).

## Main vault (your own devices)

1. Unlock the vault.
2. Open **Settings → Sync**.
3. Enter the server address and the vault token, then save.
4. Sync. Other devices of yours use the same vault id and a token for that vault (one token per device is easier to revoke).

The person joining with an administrator invite installs the app, chooses **their own master password**, adds their data, and pastes the invite. The invite never contains a password or encryption key.

## rContact shared vaults

Shared vaults in rContact live under **Settings → Shared**, separate from the main vault in **Settings → Sync**.

**Create a shared vault**

1. On the server, issue a creator token: `creator-token create`. See [Shared vaults](shared-vaults.md).
2. In rContact, open **Settings → Shared**, save the creator token, then use **Create Shared Vault**.
3. The app creates the vault, registers it on the server, and keeps the owner token.

**Invite a member**

The owner opens the shared vault card, then **Invite** (or **Members**). **Mint member invite** makes a one-time `rvault-join:v1:…` code. Send it privately, together with the shared vault's master password through a separate channel if the other person does not already have it.

**Join a shared vault**

Use **Settings → Shared → Join with Invite**, or **Join a shared vault with an invite…** on the unlock screen. Enter the server address, the member invite and the shared vault's master password.

Owners can list members, revoke one member, or wipe the shared vault for every client. A revoked member's device deletes its local copy of that shared vault.

## rCamMonitor

- The personal vault syncs from **Settings → Sync**.
- Shared vaults are **Settings → Shared**: **Create Shared Vault**, **Join with Invite**, members and invites.
- Save the creator token on the **Creator token** card with **Save Creator Token** (or **Remove Creator Token**), or enter **rVaultSync server URL (optional)** and **Creator token (optional)** in **Create Shared Vault**.
- An administrator invite for a shared vault is pasted in **Settings → Shared**.

## After connecting

While a vault is open, the app can keep a live-update connection so changes from another device show up within a second or two. The message contains only a sequence number, never data. This needs rVaultSync 0.2.0 or newer.

If sync fails, see [Troubleshooting](troubleshooting.md).
