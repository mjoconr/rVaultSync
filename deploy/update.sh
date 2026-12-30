#!/usr/bin/env bash
# Update rvault-sync-server to the latest GitHub release of mjoconr/rVaultSync.
#
#  1. Asks the GitHub API for the latest (published, non-draft) release.
#  2. Downloads rvault-sync-server-<target>.tar.gz and SHA256SUMS for this
#     machine's architecture (x86_64 or aarch64 Linux).
#  3. Verifies the SHA-256 checksum and the signed build-provenance attestation
#     (needs the GitHub CLI, gh). This is fail-closed: if gh is missing or the
#     attestation does not verify, nothing is installed. Opt out only on purpose
#     with --skip-attestation or RVAULT_SYNC_UPDATE_ATTESTATION=0.
#  4. Atomically swaps /usr/local/bin/rvault-sync-server (keeps the old one).
#  5. Restarts the service and checks http://127.0.0.1:8787/health.
#  6. Rolls back to the previous binary automatically if the check fails.
#  7. Refuses any release whose tag commit is not an ancestor of origin/main
#     (main-only guard; same rule as the shared scripts/main_guard.py).
#
# Usage: update.sh [--force] [--dry-run] [--skip-attestation]
#        update.sh --check-main <tag>   (guard only, nothing installed)
# Environment overrides: RVAULT_SYNC_UPDATE_REPO, RVAULT_SYNC_UPDATE_BIN,
#   RVAULT_SYNC_UPDATE_SERVICE, RVAULT_SYNC_UPDATE_HEALTH_URL,
#   RVAULT_SYNC_UPDATE_TARGET, RVAULT_SYNC_UPDATE_API_URL,
#   RVAULT_SYNC_UPDATE_GITHUB_API,
#   RVAULT_SYNC_UPDATE_ATTESTATION (default 1 = require `gh attestation verify`;
#   0 = skip it, not recommended).
set -euo pipefail

REPO="${RVAULT_SYNC_UPDATE_REPO:-mjoconr/rVaultSync}"
BIN="${RVAULT_SYNC_UPDATE_BIN:-/usr/local/bin/rvault-sync-server}"
SERVICE="${RVAULT_SYNC_UPDATE_SERVICE:-rvault-sync-server.service}"
HEALTH_URL="${RVAULT_SYNC_UPDATE_HEALTH_URL:-http://127.0.0.1:8787/health}"
GITHUB_API="${RVAULT_SYNC_UPDATE_GITHUB_API:-https://api.github.com}"
API="${RVAULT_SYNC_UPDATE_API_URL:-${GITHUB_API}/repos/${REPO}/releases/latest}"
ATTEST="${RVAULT_SYNC_UPDATE_ATTESTATION:-1}"

FORCE=0
DRY_RUN=0
CHECK_MAIN=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --force) FORCE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --skip-attestation) ATTEST=0 ;;
    --check-main) shift; CHECK_MAIN="${1:-}"; [ -n "$CHECK_MAIN" ] || { echo "--check-main needs a tag" >&2; exit 2; } ;;
    -h|--help) sed -n '2,/^set -/{/^set -/!p;}' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

log() { echo "rvault-sync-update: $*"; }
die() { log "ERROR: $*" >&2; exit 1; }

for tool in curl sha256sum systemctl install mktemp tar uname; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

if [ -n "${RVAULT_SYNC_UPDATE_TARGET:-}" ]; then
  TARGET="$RVAULT_SYNC_UPDATE_TARGET"
else
  case "$(uname -m)" in
    x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
    aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
fi
ASSET="rvault-sync-server-${TARGET}.tar.gz"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Refuse a release tag whose commit is not on origin/main (GitHub compare API:
# base=<tag sha>, head=main -> "ahead" or "identical" means the tag is merged).
require_on_main() {
  tag="$1"
  api="${GITHUB_API}/repos/${REPO}"
  curl -fsSL --retry 3 --max-time 60 \
    -H "Accept: application/vnd.github+json" \
    -H "User-Agent: rvault-sync-update" \
    "$api/commits/${tag}" -o "$WORK/tag.json" 2>/dev/null \
    || die "could not resolve release tag $tag via the GitHub API"
  if command -v jq >/dev/null 2>&1; then
    SHA="$(jq -r '.sha // empty' "$WORK/tag.json")"
  else
    SHA="$(grep -o '"sha": *"[0-9a-f]\{40\}"' "$WORK/tag.json" | sed -n 1p | sed 's/.*"\([0-9a-f]\{40\}\)"$/\1/')"
  fi
  if [ -z "$SHA" ] || [ "$SHA" = "null" ]; then
    die "could not resolve release tag $tag to a commit"
  fi
  curl -fsSL --retry 3 --max-time 60 \
    -H "Accept: application/vnd.github+json" \
    -H "User-Agent: rvault-sync-update" \
    "$api/compare/${SHA}...main" -o "$WORK/compare.json" 2>/dev/null \
    || die "could not compare ${tag} with main on the GitHub API"
  if command -v jq >/dev/null 2>&1; then
    STATUS="$(jq -r '.status // empty' "$WORK/compare.json")"
  else
    STATUS="$(grep -o '"status": *"[a-z]*"' "$WORK/compare.json" | sed -n 1p | sed 's/.*"\([a-z]*\)"$/\1/')"
  fi
  case "$STATUS" in
    ahead|identical) log "main-only OK: ${tag} (${SHA}) is on main" ;;
    *) die "refusing: release ${tag} (${SHA}) is not on main (status: ${STATUS:-unknown}); merge it first" ;;
  esac
}

if [ -n "$CHECK_MAIN" ]; then
  require_on_main "$CHECK_MAIN"
  exit 0
fi

log "checking ${API}"
curl -fsSL --retry 3 --max-time 60 \
  -H "Accept: application/vnd.github+json" \
  -H "User-Agent: rvault-sync-update" \
  "$API" -o "$WORK/release.json" || die "could not reach the GitHub API"

# Minimal JSON extraction without jq (jq is used when available).
if command -v jq >/dev/null 2>&1; then
  TAG="$(jq -r '.tag_name' "$WORK/release.json")"
  TAR_URL="$(jq -r --arg n "$ASSET" '.assets[] | select(.name == $n) | .browser_download_url' "$WORK/release.json")"
  SUMS_URL="$(jq -r '.assets[] | select(.name == "SHA256SUMS") | .browser_download_url' "$WORK/release.json")"
else
  TAG="$(grep -o '"tag_name": *"[^"]*"' "$WORK/release.json" | sed -n 1p | sed 's/.*"\([^"]*\)"$/\1/')"
  TAR_URL="$(grep -o '"browser_download_url": *"[^"]*/'"$ASSET"'"' "$WORK/release.json" | sed -n 1p | sed 's/.*"\(https[^"]*\)"$/\1/')"
  SUMS_URL="$(grep -o '"browser_download_url": *"[^"]*/SHA256SUMS"' "$WORK/release.json" | sed -n 1p | sed 's/.*"\(https[^"]*\)"$/\1/')"
fi
if [ -z "$TAG" ] || [ "$TAG" = "null" ]; then die "no release tag found"; fi
[ -n "$TAR_URL" ] || die "release $TAG has no asset named $ASSET"
[ -n "$SUMS_URL" ] || die "release $TAG has no SHA256SUMS"
require_on_main "$TAG"
WANT="${TAG#v}"

CURRENT=""
if [ -x "$BIN" ]; then
  CURRENT="$("$BIN" --version 2>/dev/null | awk '{print $NF}' || true)"
fi
log "installed: ${CURRENT:-none}, latest: ${WANT} (${TARGET})"
if [ "$FORCE" -eq 0 ] && [ "$CURRENT" = "$WANT" ]; then
  log "already up to date"
  exit 0
fi

log "downloading $ASSET ($TAG)"
curl -fsSL --retry 3 --max-time 300 "$TAR_URL" -o "$WORK/$ASSET" || die "download failed"
curl -fsSL --retry 3 --max-time 60 "$SUMS_URL" -o "$WORK/SHA256SUMS" || die "checksum download failed"

( cd "$WORK" && grep -E "[[:space:]]\*?${ASSET}\$" SHA256SUMS > expected.txt ) \
  || die "SHA256SUMS has no entry for $ASSET"
( cd "$WORK" && sha256sum -c expected.txt >/dev/null ) || die "checksum mismatch — refusing to install"
log "checksum OK"

if [ "$ATTEST" = "0" ]; then
  log "WARNING: attestation check skipped (--skip-attestation / RVAULT_SYNC_UPDATE_ATTESTATION=0); only the checksum was verified"
else
  command -v gh >/dev/null 2>&1 \
    || die "the GitHub CLI (gh) is required to verify the build-provenance attestation. Install it from https://cli.github.com/, or pass --skip-attestation to install with only the checksum check"
  gh attestation verify "$WORK/$ASSET" --repo "$REPO" >/dev/null \
    || die "build-provenance attestation did not verify — refusing to install. If gh is not signed in, run 'gh auth login' or set GH_TOKEN; to bypass on purpose pass --skip-attestation"
  log "attestation OK"
fi

mkdir -p "$WORK/x"
tar -xzf "$WORK/$ASSET" -C "$WORK/x" --no-same-owner
NEW="$(find "$WORK/x" -type f -name rvault-sync-server | sed -n 1p)"
[ -n "$NEW" ] || die "archive has no rvault-sync-server binary"
chmod 0755 "$NEW"
GOT="$("$NEW" --version 2>/dev/null | awk '{print $NF}' || true)"
[ -n "$GOT" ] || die "downloaded binary does not run on this machine"
[ "$GOT" = "$WANT" ] || die "archive reports version $GOT, expected $WANT"

if [ "$DRY_RUN" -eq 1 ]; then
  log "dry run: would install $TAG to $BIN and restart $SERVICE"
  exit 0
fi

health_ok() {
  for _ in $(seq 1 15); do
    if curl -fsS --max-time 3 "$HEALTH_URL" 2>/dev/null | grep -q '"ok"'; then
      return 0
    fi
    sleep 2
  done
  return 1
}

PREV="${BIN}.previous"
if [ -e "$BIN" ]; then
  cp -p "$BIN" "$PREV"
fi
# Atomic swap: write next to the target, then rename over it.
install -m 0755 "$NEW" "${BIN}.new"
mv -f "${BIN}.new" "$BIN"
log "installed $TAG, restarting $SERVICE"
systemctl restart "$SERVICE" || true

if health_ok; then
  log "health check passed — now running $TAG"
  exit 0
fi

log "health check FAILED after update"
if [ -e "$PREV" ]; then
  log "rolling back to the previous binary"
  install -m 0755 "$PREV" "${BIN}.new"
  mv -f "${BIN}.new" "$BIN"
  systemctl restart "$SERVICE" || true
  if health_ok; then
    log "rollback succeeded; still on ${CURRENT:-previous version}"
  else
    log "rollback did not restore health — check: journalctl -u $SERVICE"
  fi
fi
exit 1
