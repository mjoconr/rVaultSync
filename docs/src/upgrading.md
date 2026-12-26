# Upgrading from rcontact-sync-server

rVaultSync reads an `rcontact-sync-server` v0.3.x (or `rvaultwiki-sync-server`) database as it is: same tables, same tokens and same sequence numbers. Apps need no changes and keep their tokens. On first open it adds a `role` column (existing tokens become **owner**), plus tables for creator tokens, member invites and wipe tombstones (`wiped_vaults`). Sync endpoints behave as before. Existing clients keep working; newer clients can use `GET /status`, `token_revoked` and `vault_wiped`.

## Option A: swap the program, keep everything else

```bash
systemctl disable --now rcontact-sync-update.timer
install -m 0755 rvault-sync-server /usr/local/bin/
cp -p /var/lib/rcontact/sync.sqlite /var/lib/rcontact/sync.sqlite.bak-$(date +%F)
systemctl edit rcontact-sync-server
#   [Service]
#   ExecStart=
#   ExecStart=/usr/local/bin/rvault-sync-server serve
systemctl restart rcontact-sync-server
curl -s http://127.0.0.1:8787/health          # "service":"rvault-sync-server"
sudo -u rcontact rvault-sync-server vault list
```

The old `/etc/rcontact/sync.env` settings are still used. The default size limits are now 32 MiB per record and 160 MiB per upload, instead of 4 MiB and 64 MiB.

## Option B: move to the new layout

Stop and disable `rcontact-sync-server` and its update timer, copy `/var/lib/rcontact/sync.sqlite` to `/var/lib/rvault-sync/sync.sqlite` (owner `rvault-sync`, mode `600`), then follow [Installing](install.md#linux-server-proxmox-lxc--caddy). Keep the old database until every device syncs.
