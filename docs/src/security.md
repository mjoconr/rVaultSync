# Security model

- The server never sees plain data, master passwords or vault keys. Apps encrypt everything before sending it.
- The server does see vault, record and device ids, timestamps, sizes, which records are deleted, and the app and note labels that the administrator sets. Those labels are never sent to apps.
- A malicious server, or anyone holding a token, cannot read or forge records. It could withhold updates or send back an older genuine version of a record.
- Tokens are 256-bit random values, shown once, stored only as SHA-256 hashes and compared in constant time.
- Each vault has its own tokens. A token for one vault does not give access to another.
- Creator tokens can create vaults; they cannot sync. Owner tokens can invite and revoke members of their own vault, and can wipe the vault for every client. Member tokens can only sync that vault.
- A revoked token is reported as `token_revoked`. A wiped vault is reported as `vault_wiped` only to a caller that still holds a token that belonged to that vault.
- Tokens that existed before roles were added are treated as owner tokens, so current apps keep syncing.
- Error messages are fixed texts and don't leak paths or database errors.
- The systemd service runs as its own user with restricted permissions, and the database file is readable only by that user.
- Use HTTPS in front of the server, except on localhost, a local network or Tailscale. See [Reaching the server](expose.md).
- An optional reverse tunnel can publish the server without a public IP. The tunnel hostname appears in certificate-transparency logs. A route name is not authentication. Tokens are still required. Once the tunnel is on, loopback is not treated as trusted: every vault request still needs its token. See [Reverse tunnel](tunnel.md).

rVaultSync has not had an independent security audit.
