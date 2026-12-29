# Automatic updates (Linux)

`deploy/update.sh` checks the latest release, downloads the right file, checks its checksum and its signed build record, checks that the new program runs, installs it, restarts the service and checks `/health`. If the check fails, it goes back to the previous version automatically.

The signature check uses the GitHub CLI `gh`, and the update stops if `gh` is missing or the check fails. Sign `gh` in with `gh auth login`, or set `GH_TOKEN` for unattended runs.

```bash
install -m 0755 deploy/update.sh /usr/local/sbin/rvault-sync-update.sh
install -m 0644 deploy/systemd/rvault-sync-updater.service \
                deploy/systemd/rvault-sync-updater.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now rvault-sync-updater.timer

/usr/local/sbin/rvault-sync-update.sh --dry-run    # check without installing
systemctl start rvault-sync-updater.service        # update now
journalctl -u rvault-sync-updater                  # what happened
```

The timer runs daily, with up to 2 hours of random delay.

After an update, `/health` should report the new version. Tokens and the database are left as they are. If the reverse tunnel is on, the saved identity keeps the same public URL.

On macOS, use `rvault-sync update`.
