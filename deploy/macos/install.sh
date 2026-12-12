#!/usr/bin/env bash
# rVaultSync for macOS: install, run in the background with launchd, update, uninstall.
#
# Install or update (safe to re-run; your settings and database are kept):
#   deploy/macos/install.sh
#   curl -fsSL https://raw.githubusercontent.com/mjoconr/rVaultSync/main/deploy/macos/install.sh | bash
#
# After installing, the same script is available as the command
#   rvault-sync            (= ~/.local/bin/rvault-sync)
#
# Usage: install.sh [install|update] [options]
#        install.sh status | logs [-f] | start | stop | restart | admin [args...]
#        install.sh uninstall [--purge]
#
# Options:
#   --prefix DIR      where to put the binaries (default: ~/.local/bin, never needs sudo)
#   --version vX.Y.Z  install this release instead of the latest one
#   --from FILE       install from a local release tarball instead of downloading
#   --no-service      only install the binaries; do not set up or start launchd
#   --purge           with uninstall: also delete the database, settings and logs
#   --force           reinstall even if that version is already installed
#   -h, --help        show this help
#
# What an install does:
#   1. Picks the Apple Silicon (aarch64-apple-darwin) or Intel (x86_64-apple-darwin) build.
#   2. Downloads rvault-sync-server-<target>.tar.gz + SHA256SUMS from the GitHub
#      release and checks the SHA-256 checksum.
#   3. Verifies the code signature (fail-closed): codesign --verify --strict must
#      pass and the binary must be signed by a "Developer ID Application"
#      certificate with Team ID D4M4UVCKA6, otherwise nothing is installed.
#   4. Installs rvault-sync-server and the rvault-sync helper into the prefix.
#   5. Creates ~/Library/Application Support/rvault-sync (0700) with a starter
#      sync.env (never overwritten once it exists) and ~/Library/Logs.
#   6. Writes ~/Library/LaunchAgents/io.github.mjoconr.rvault-sync-server.plist
#      and (re)loads it, so the server starts at login and restarts if it stops.
#   7. Checks http://127.0.0.1:<port>/health; on an update that fails the check
#      it rolls back to the previous binary.
#
# Environment overrides (mainly for testing): RVAULT_SYNC_MAC_REPO,
#   RVAULT_SYNC_MAC_API_URL, RVAULT_SYNC_MAC_PREFIX, RVAULT_SYNC_MAC_DATA_DIR,
#   RVAULT_SYNC_MAC_LOG_DIR, RVAULT_SYNC_MAC_LAUNCH_AGENTS, RVAULT_SYNC_MAC_NO_LAUNCHD=1.
#   RVAULT_SYNC_ALLOW_UNSIGNED=1 skips the signature check (only for a local build you trust).
set -euo pipefail

REPO="${RVAULT_SYNC_MAC_REPO:-mjoconr/rVaultSync}"
API="${RVAULT_SYNC_MAC_API_URL:-https://api.github.com/repos/${REPO}/releases/latest}"
LABEL="io.github.mjoconr.rvault-sync-server"
PREFIX="${RVAULT_SYNC_MAC_PREFIX:-$HOME/.local/bin}"
DATA_DIR="${RVAULT_SYNC_MAC_DATA_DIR:-$HOME/Library/Application Support/rvault-sync}"
LOG_DIR="${RVAULT_SYNC_MAC_LOG_DIR:-$HOME/Library/Logs}"
AGENTS_DIR="${RVAULT_SYNC_MAC_LAUNCH_AGENTS:-$HOME/Library/LaunchAgents}"
NO_LAUNCHD="${RVAULT_SYNC_MAC_NO_LAUNCHD:-0}"

ENV_FILE="$DATA_DIR/sync.env"
RUNNER="$DATA_DIR/run-server.sh"
DB_FILE="$DATA_DIR/sync.sqlite"
LOG_FILE="$LOG_DIR/rvault-sync-server.log"
PLIST="$AGENTS_DIR/$LABEL.plist"
SERVER="$PREFIX/rvault-sync-server"
HELPER="$PREFIX/rvault-sync"
DOMAIN="gui/$(id -u)"

VERSION=""
FROM=""
NO_SERVICE=0
PURGE=0
FORCE=0
ACTION="install"
PASS_ARGS=()

log() { echo "rvault-sync: $*"; }
die() { echo "rvault-sync: ERROR: $*" >&2; exit 1; }

usage() { sed -n '2,/^set -/{/^set -/!p;}' "$0" 2>/dev/null || echo "see deploy/macos/install.sh"; }

while [ $# -gt 0 ]; do
  case "$1" in
    install|update) ACTION="$1"; shift ;;
    status|logs|start|stop|restart|uninstall) ACTION="$1"; shift ;;
    admin|serve|vault|token|invite|tui)
      ACTION="$1"; shift; PASS_ARGS=("$@"); break ;;
    --update) ACTION=update; shift ;;
    --uninstall) ACTION=uninstall; shift ;;
    --status) ACTION=status; shift ;;
    --prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; PREFIX="$2"; shift 2 ;;
    --prefix=*) PREFIX="${1#--prefix=}"; shift ;;
    --version) [ $# -ge 2 ] || die "--version needs a tag"; VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#--version=}"; shift ;;
    --from) [ $# -ge 2 ] || die "--from needs a tarball"; FROM="$2"; shift 2 ;;
    --from=*) FROM="${1#--from=}"; shift ;;
    --no-service) NO_SERVICE=1; shift ;;
    --purge) PURGE=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -f|--follow) PASS_ARGS[${#PASS_ARGS[@]}]="-f"; shift ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
  SERVER="$PREFIX/rvault-sync-server"
  HELPER="$PREFIX/rvault-sync"
done

[ "$(uname -s)" = "Darwin" ] || die "this script is for macOS; on Linux see deploy/systemd and deploy/update.sh"

xml_escape() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

# Value of KEY in sync.env (last assignment wins), without surrounding quotes.
env_value() {
  [ -f "$ENV_FILE" ] || return 0
  sed -n -E "s/^[[:space:]]*(export[[:space:]]+)?$1=(.*)$/\2/p" "$ENV_FILE" | tail -1 \
    | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

bind_addr() { local b; b="$(env_value RVAULT_SYNC_BIND)"; echo "${b:-127.0.0.1:8787}"; }
health_url() {
  local b host port
  b="$(bind_addr)"; host="${b%:*}"; port="${b##*:}"
  case "$host" in 0.0.0.0|"[::]"|"::"|"") host="127.0.0.1" ;; esac
  echo "http://${host}:${port}/health"
}

health_ok() {
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if curl -fsS --max-time 3 "$(health_url)" 2>/dev/null | grep -q '"ok"'; then return 0; fi
    sleep 1
  done
  return 1
}

loaded() { launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; }

load_agent() {
  if [ "$NO_LAUNCHD" = 1 ]; then log "(launchd disabled)"; return 0; fi
  if loaded; then launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true; fi
  # bootout is asynchronous; wait until the old job is gone.
  for _ in 1 2 3 4 5 6 7 8 9 10; do loaded || break; sleep 0.5; done
  launchctl enable "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
  launchctl bootstrap "$DOMAIN" "$PLIST" || launchctl load -w "$PLIST"
}

unload_agent() {
  [ "$NO_LAUNCHD" = 1 ] && return 0
  if loaded; then launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || launchctl unload "$PLIST" >/dev/null 2>&1 || true; fi
  return 0
}

# ---------------------------------------------------------------- service commands
cmd_status() {
  local v="not installed"
  [ -x "$SERVER" ] && v="$("$SERVER" --version 2>/dev/null || echo unknown)"
  echo "binary:   $SERVER ($v)"
  echo "settings: $ENV_FILE"
  echo "database: $(env_value RVAULT_SYNC_DB)"
  echo "log:      $LOG_FILE"
  if [ -f "$PLIST" ]; then echo "agent:    $PLIST"; else echo "agent:    not installed"; fi
  if [ "$NO_LAUNCHD" != 1 ]; then
    if loaded; then
      echo "launchd:  loaded$(launchctl print "$DOMAIN/$LABEL" 2>/dev/null | sed -n -E 's/^[[:space:]]*(pid|state) = (.*)$/, \1 \2/p' | tr -d '\n')"
    else
      echo "launchd:  not loaded"
    fi
  fi
  local h
  if h="$(curl -fsS --max-time 3 "$(health_url)" 2>/dev/null)"; then echo "health:   $h"; else echo "health:   not responding at $(health_url)"; fi
}

cmd_logs() {
  [ -f "$LOG_FILE" ] || die "no log yet at $LOG_FILE"
  if [ "${#PASS_ARGS[@]}" -gt 0 ]; then tail -n 100 -f "$LOG_FILE"; else tail -n 100 "$LOG_FILE"; fi
}

cmd_restart() {
  [ -f "$PLIST" ] || die "not installed (no $PLIST)"
  if [ "$NO_LAUNCHD" != 1 ] && loaded; then
    launchctl kickstart -k "$DOMAIN/$LABEL"
  else
    load_agent
  fi
  if health_ok; then log "running — $(curl -fsS --max-time 3 "$(health_url)")"; else
    log "not responding at $(health_url); see: rvault-sync logs"; return 1
  fi
}

cmd_passthrough() {
  [ -x "$SERVER" ] || die "$SERVER is not installed"
  # Admin commands read RVAULT_SYNC_DB / RVAULT_SYNC_PUBLIC_URL from the environment.
  if [ -f "$ENV_FILE" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
  fi
  export RVAULT_SYNC_DB="${RVAULT_SYNC_DB:-$DB_FILE}"
  if [ "$ACTION" = admin ]; then exec "$SERVER" admin ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}; fi
  exec "$SERVER" "$ACTION" ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
}

cmd_uninstall() {
  unload_agent
  rm -f "$PLIST" "$RUNNER" "$SERVER" "$SERVER.previous" "$HELPER"
  log "stopped the service and removed the launch agent and binaries"
  if [ "$PURGE" -eq 1 ]; then
    rm -rf "$DATA_DIR"; rm -f "$LOG_FILE"
    log "deleted $DATA_DIR and $LOG_FILE"
  else
    log "kept your database and settings in $DATA_DIR (use --purge to delete them)"
  fi
}

# ---------------------------------------------------------------- install / update
detect_target() {
  local m; m="$(uname -m)"
  # A shell running under Rosetta reports x86_64; install the native build anyway.
  if [ "$m" = "x86_64" ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then m="arm64"; fi
  case "$m" in
    arm64|aarch64) echo "aarch64-apple-darwin" ;;
    x86_64|amd64) echo "x86_64-apple-darwin" ;;
    *) die "unsupported architecture: $m" ;;
  esac
}

sha256_check() { # dir asset
  ( cd "$1" && grep -E "[[:space:]]\*?$2\$" SHA256SUMS > expected.txt ) || die "SHA256SUMS has no entry for $2"
  ( cd "$1" && shasum -a 256 -c expected.txt >/dev/null ) || die "checksum mismatch — refusing to install"
}

write_runner() {
  local tmp="$RUNNER.tmp"
  cat > "$tmp" <<EOF
#!/bin/sh
# Written by deploy/macos/install.sh — starts rvault-sync-server with the settings
# in sync.env. Edit sync.env, then run: rvault-sync restart
set -a
[ -f "$ENV_FILE" ] && . "$ENV_FILE"
set +a
: "\${RVAULT_SYNC_DB:=$DB_FILE}"
: "\${RVAULT_SYNC_BIND:=127.0.0.1:8787}"
export RVAULT_SYNC_DB RVAULT_SYNC_BIND
umask 077
exec "$SERVER" serve
EOF
  chmod 0700 "$tmp"; mv -f "$tmp" "$RUNNER"
}

write_plist() {
  mkdir -p "$AGENTS_DIR"
  local tmp="$PLIST.tmp"
  cat > "$tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- rVaultSync server — installed by deploy/macos/install.sh -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$(xml_escape "$RUNNER")</string>
  </array>
  <key>WorkingDirectory</key>
  <string>$(xml_escape "$DATA_DIR")</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>$(xml_escape "$LOG_FILE")</string>
  <key>StandardErrorPath</key>
  <string>$(xml_escape "$LOG_FILE")</string>
</dict>
</plist>
EOF
  plutil -lint "$tmp" >/dev/null || die "generated launch agent is invalid"
  chmod 0644 "$tmp"; mv -f "$tmp" "$PLIST"
}

cmd_done_notes() {
  cat <<EOF

rVaultSync on this Mac:
  Status:    rvault-sync status
  Logs:      rvault-sync logs        (follow: rvault-sync logs -f)
  Restart:   rvault-sync restart     (after editing $ENV_FILE)
  Stop:      rvault-sync stop
  Update:    rvault-sync update
  Admin:     rvault-sync admin       (vaults, tokens, invite codes)
  Uninstall: rvault-sync uninstall   (keeps the database; add --purge to delete it)
  Server:    http://$(bind_addr)   (database: $(env_value RVAULT_SYNC_DB))
EOF
  case ":$PATH:" in
    *":$PREFIX:"*) ;;
    *) echo "  Note: $PREFIX is not on your PATH; add it, or call $HELPER directly." ;;
  esac
}

EXPECTED_TEAM_ID="D4M4UVCKA6"

# Fail closed unless the binary is validly signed by a Developer ID Application
# certificate belonging to EXPECTED_TEAM_ID. codesign -dv writes to stderr.
verify_signature() {
  local bin="$1" info authority team
  command -v codesign >/dev/null 2>&1 \
    || die "codesign not found, cannot verify the signature of the download (refusing to install)"
  codesign --verify --strict "$bin" >/dev/null 2>&1 \
    || die "code signature of the downloaded binary is invalid or missing (refusing to install)"
  info="$(codesign -dv --verbose=4 "$bin" 2>&1)" \
    || die "could not read the code signature of the downloaded binary (refusing to install)"
  authority="$(printf '%s\n' "$info" | sed -n '/^Authority=/{s///p;q;}')"
  team="$(printf '%s\n' "$info" | sed -n '/^TeamIdentifier=/{s///p;q;}')"
  case "$authority" in
    "Developer ID Application: "*) ;;
    *) die "binary is not signed by a Developer ID Application certificate (got: ${authority:-none}); refusing to install" ;;
  esac
  [ "$team" = "$EXPECTED_TEAM_ID" ] \
    || die "binary is signed by Team ID ${team:-none}, expected $EXPECTED_TEAM_ID; refusing to install"
  log "code signature OK: $authority"
}

cmd_install() {
  local tool
  for tool in curl tar shasum plutil launchctl uname mktemp; do
    command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
  done
  local target asset work tag tar_url sums_url url
  target="$(detect_target)"
  asset="rvault-sync-server-${target}.tar.gz"
  work="$(mktemp -d "${TMPDIR:-/tmp}/rvault-sync.XXXXXX")"
  # Global: the EXIT trap runs after cmd_install's locals are gone.
  WORK_DIR="$work"
  trap 'rm -rf "$WORK_DIR"' EXIT

  if [ -n "$FROM" ]; then
    [ -f "$FROM" ] || die "no such file: $FROM"
    cp "$FROM" "$work/$asset"
    if [ -f "$(dirname "$FROM")/SHA256SUMS" ]; then
      cp "$(dirname "$FROM")/SHA256SUMS" "$work/SHA256SUMS"
      sha256_check "$work" "$asset"; log "checksum OK"
    else
      log "WARNING: no SHA256SUMS next to $FROM — checksum not verified"
    fi
  else
    url="$API"
    [ -n "$VERSION" ] && url="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
    log "checking $url"
    curl -fsSL --retry 3 --max-time 60 -H "Accept: application/vnd.github+json" \
      -H "User-Agent: rvault-sync-macos" "$url" -o "$work/release.json" \
      || die "could not find the release (is ${VERSION:-the latest release} published?)"
    if command -v jq >/dev/null 2>&1; then
      tag="$(jq -r '.tag_name' "$work/release.json")"
      tar_url="$(jq -r --arg n "$asset" '.assets[] | select(.name == $n) | .browser_download_url' "$work/release.json")"
      sums_url="$(jq -r '.assets[] | select(.name == "SHA256SUMS") | .browser_download_url' "$work/release.json")"
    else
      tag="$(grep -o '"tag_name": *"[^"]*"' "$work/release.json" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
      tar_url="$(grep -o '"browser_download_url": *"[^"]*/'"$asset"'"' "$work/release.json" | head -1 | sed 's/.*"\(https[^"]*\)"$/\1/')"
      sums_url="$(grep -o '"browser_download_url": *"[^"]*/SHA256SUMS"' "$work/release.json" | head -1 | sed 's/.*"\(https[^"]*\)"$/\1/')"
    fi
    if [ -z "$tag" ] || [ "$tag" = "null" ]; then die "no release tag found"; fi
    if [ -z "$tar_url" ] || [ "$tar_url" = "null" ]; then die "release $tag has no macOS asset $asset"; fi
    if [ -z "$sums_url" ] || [ "$sums_url" = "null" ]; then die "release $tag has no SHA256SUMS"; fi
    log "downloading $asset ($tag)"
    curl -fsSL --retry 3 --max-time 300 "$tar_url" -o "$work/$asset" || die "download failed"
    curl -fsSL --retry 3 --max-time 60 "$sums_url" -o "$work/SHA256SUMS" || die "checksum download failed"
    sha256_check "$work" "$asset"; log "checksum OK"
  fi

  mkdir -p "$work/x"
  tar -xzf "$work/$asset" -C "$work/x"
  local new helper_src got
  new="$(find "$work/x" -type f -name rvault-sync-server | head -1)"
  [ -n "$new" ] || die "archive has no rvault-sync-server binary"
  chmod 0755 "$new"
  xattr -d com.apple.quarantine "$new" 2>/dev/null || true
  helper_src="$(find "$work/x" -type f -path '*/deploy/macos/install.sh' | head -1)"
  got="$("$new" --version 2>/dev/null | awk '{print $NF}' || true)"
  [ -n "$got" ] || die "downloaded binary does not run on this Mac"
  if [ "${RVAULT_SYNC_ALLOW_UNSIGNED:-0}" = "1" ]; then
    log "WARNING: RVAULT_SYNC_ALLOW_UNSIGNED=1 — skipping the code-signature check"
  else
    verify_signature "$new"
  fi

  local current="" upgrading=0
  [ -x "$SERVER" ] && current="$("$SERVER" --version 2>/dev/null | awk '{print $NF}' || true)"
  [ -n "$current" ] && upgrading=1
  log "installed: ${current:-none}, installing: $got ($target)"

  # Directories and starter settings (existing settings are never overwritten).
  mkdir -p "$PREFIX" "$LOG_DIR"
  ( umask 077; mkdir -p "$DATA_DIR" )
  chmod 0700 "$DATA_DIR"
  if [ ! -f "$ENV_FILE" ]; then
    ( umask 077; cat > "$ENV_FILE" <<EOF
# rVaultSync settings for this Mac (sourced by run-server.sh and rvault-sync).
# After editing, restart the server:  rvault-sync restart
RVAULT_SYNC_DB="$DB_FILE"
RVAULT_SYNC_BIND=127.0.0.1:8787
# Public https:// address of this server, put into invite codes (admin only):
# RVAULT_SYNC_PUBLIC_URL=https://sync.example.com
# Optional legacy token accepted for all vaults (>= 16 chars):
# RVAULT_SYNC_TOKEN=
EOF
    )
    chmod 0600 "$ENV_FILE"
    log "wrote starter settings $ENV_FILE"
  else
    log "keeping existing settings $ENV_FILE"
  fi

  if [ "$FORCE" -eq 0 ] && [ "$upgrading" -eq 1 ] && [ "$current" = "$got" ] && [ "$NO_SERVICE" -eq 0 ] \
     && [ "$NO_LAUNCHD" != 1 ] && loaded && curl -fsS --max-time 3 "$(health_url)" 2>/dev/null | grep -q '"ok"'; then
    if [ -n "$helper_src" ]; then install -m 0755 "$helper_src" "$HELPER"; fi
    log "already up to date and running ($got)"
    cmd_done_notes
    return 0
  fi

  # Atomic swap, keeping the previous binary for rollback.
  if [ -e "$SERVER" ]; then cp -p "$SERVER" "$SERVER.previous"; fi
  install -m 0755 "$new" "$SERVER.new"
  mv -f "$SERVER.new" "$SERVER"
  if [ -n "$helper_src" ]; then
    if [ "$helper_src" != "$HELPER" ]; then install -m 0755 "$helper_src" "$HELPER"; fi
  elif [ -f "$0" ] && [ -r "$0" ]; then
    case "$0" in "$HELPER") ;; *) install -m 0755 "$0" "$HELPER" ;; esac
  else
    if curl -fsSL --max-time 60 "https://raw.githubusercontent.com/${REPO}/main/deploy/macos/install.sh" -o "$HELPER"; then
      chmod 0755 "$HELPER"
    else
      log "could not install the rvault-sync helper"
    fi
  fi
  log "installed rvault-sync-server $got to $SERVER"

  if [ "$NO_SERVICE" -eq 1 ]; then
    log "--no-service: not touching launchd"
    cmd_done_notes
    return 0
  fi

  write_runner
  write_plist
  if [ "$NO_LAUNCHD" = 1 ]; then
    log "(launchd disabled: agent written to $PLIST but not loaded)"
    cmd_done_notes
    return 0
  fi
  load_agent
  if health_ok; then
    log "running — $(curl -fsS --max-time 3 "$(health_url)")"
    cmd_done_notes
    return 0
  fi

  log "health check FAILED at $(health_url)"
  tail -n 20 "$LOG_FILE" 2>/dev/null || true
  if [ "$upgrading" -eq 1 ] && [ -e "$SERVER.previous" ]; then
    log "rolling back to the previous binary ($current)"
    install -m 0755 "$SERVER.previous" "$SERVER.new"; mv -f "$SERVER.new" "$SERVER"
    cmd_restart >/dev/null 2>&1 || true
    if health_ok; then log "rollback succeeded; still on $current"; else log "rollback did not restore health — see $LOG_FILE"; fi
  else
    log "see the log: $LOG_FILE"
  fi
  exit 1
}

case "$ACTION" in
  install|update) cmd_install ;;
  status) cmd_status ;;
  logs) cmd_logs ;;
  start) [ -f "$PLIST" ] || die "not installed (no $PLIST)"; load_agent; health_ok || true; cmd_status ;;
  stop) unload_agent; log "stopped (starts again at next login, or with: rvault-sync start)" ;;
  restart) cmd_restart ;;
  uninstall) cmd_uninstall ;;
  admin|serve|vault|token|invite|tui) cmd_passthrough ;;
esac
