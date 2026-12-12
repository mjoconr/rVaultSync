#!/usr/bin/env bash
# Remove the rVaultSync launch agent and binaries on macOS.
# The database and settings in ~/Library/Application Support/rvault-sync are kept
# unless you pass --purge.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exec bash "$here/install.sh" uninstall "$@"
