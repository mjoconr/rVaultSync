# Make a shared vault creator token

You get a creator token that a trusted device can use to make a **shared vault**.

1. Make the creator token. Copy it now.

```bash
sudo -u rvault-sync rvault-sync-server creator-token create --label "Alex phone" --expires-in-days 90
```

![Creator token output with a placeholder token.](shared-vaults-1-linux.png)

```text
New creator token f9cbeb8ff3ed9e6d (Alex phone):

rvs_EXAMPLE_TOKEN_DO_NOT_USE
```

2. List creator tokens. The list never shows the secret.

```bash
sudo -u rvault-sync rvault-sync-server creator-token list
```

![Creator token list with Alex phone highlighted.](shared-vaults-2-linux.png)

```text
TOKEN ID          LABEL                CREATED               LAST USED             EXPIRES               VAULTS  STATUS
f9cbeb8ff3ed9e6d  Alex phone           2026-12-30 00:35 UTC  -                     2027-03-30 00:35 UTC       0  ACTIVE
```

3. Give the token only to that trusted device. In rContact or rCamMonitor, save it under **Settings → Shared**.

## Done

The creator token shows as ACTIVE.

![Creator token list with ACTIVE highlighted.](shared-vaults-done-linux.png)

## If it goes wrong

- Token lost: make a new one. The old secret cannot be shown again.
- Device cannot create a vault: check the token is saved, and the server URL is right.
- Need to stop it: `creator-token revoke` with the token id.

<details>
<summary>More detail</summary>

A **creator token** can create vaults. It cannot sync a vault.

An **owner** token can sync that vault and invite members.

A **member** token can only sync that vault.

The owner makes member invites in the app (`rvault-join:v1:…`). Those are not the same as admin invite codes.

The owner can list members, remove one member, or wipe the shared vault for every device.

Admin wipe: `vault wipe <vault_id>`.

Apps must lock and delete a local shared vault when a member is removed or the vault is wiped. Member vaults must not allow bulk export or backup.

See [Read the protocol](developers.md) for the HTTP paths.

</details>
