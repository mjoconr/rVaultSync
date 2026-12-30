#!/usr/bin/env bash
# Test for the main-only guard in deploy/update.sh.
# A stub GitHub API serves tag -> commit and compare status; --check-main must
# accept a tag on main and refuse an unmerged/missing tag. Nothing is installed
# and no service is touched.
# Also re-runs the same checks with jq hidden from PATH, so the grep/sed JSON
# fallback is covered. The stub payloads include many "sha"/"status" matches so
# a leftover `grep | head -1` under pipefail would SIGPIPE (exit 141).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/update.sh"

work="$(mktemp -d)"
trap 'kill "${stub_pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
stub="$work/stub.py"
cat > "$stub" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ON_MAIN = "a" * 40
UNMERGED = "b" * 40
# Extra matches so grep -o writes more than one line; head -1 would SIGPIPE.
SHA_PAD = [{"sha": "c" * 40} for _ in range(200)]
STATUS_PAD = [{"status": "added"} for _ in range(200)]
ROUTES = {
    "/repos/test/repo/commits/v-on-main": {
        "sha": ON_MAIN, "parents": SHA_PAD, "tree": {"sha": "d" * 40},
    },
    f"/repos/test/repo/compare/{ON_MAIN}...main": {
        "status": "ahead", "ahead_by": 3, "commits": STATUS_PAD,
    },
    "/repos/test/repo/commits/v-unmerged": {
        "sha": UNMERGED, "parents": SHA_PAD, "tree": {"sha": "d" * 40},
    },
    f"/repos/test/repo/compare/{UNMERGED}...main": {
        "status": "diverged", "ahead_by": 1, "behind_by": 2, "commits": STATUS_PAD,
    },
}

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body, code = b"{}", 200
        elif self.path in ROUTES:
            body, code = json.dumps(ROUTES[self.path]).encode(), 200
        else:
            body, code = b'{"message":"Not Found"}', 404
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 "$stub" "$port" &
stub_pid=$!
for _ in $(seq 1 50); do
  curl -fsS -o /dev/null "http://127.0.0.1:$port/" 2>/dev/null && break
  sleep 0.1
done

# PATH with the tools update.sh needs, but without jq.
nojq_bin="$work/nojq-bin"
mkdir -p "$nojq_bin"
for tool in bash curl sha256sum systemctl install mktemp tar uname grep sed head rm cat env; do
  ln -s "$(command -v "$tool")" "$nojq_bin/$tool"
done
if PATH="$nojq_bin" command -v jq >/dev/null 2>&1; then
  echo "FAIL: jq is still visible on the no-jq PATH"
  exit 1
fi

fail=0
run() {
  local desc="$1" want_ok="$2" tag="$3" pattern="${4:-refusing: .*not on main}"
  local path_override="${5:-}"
  local out rc=0
  if [ -n "$path_override" ]; then
    out="$(PATH="$path_override" RVAULT_SYNC_UPDATE_REPO=test/repo RVAULT_SYNC_UPDATE_GITHUB_API="http://127.0.0.1:$port" \
           bash "$script" --check-main "$tag" 2>&1)" || rc=$?
  else
    out="$(RVAULT_SYNC_UPDATE_REPO=test/repo RVAULT_SYNC_UPDATE_GITHUB_API="http://127.0.0.1:$port" \
           bash "$script" --check-main "$tag" 2>&1)" || rc=$?
  fi
  if [ "$rc" -eq 141 ]; then
    echo "FAIL: $desc — exited 141 (SIGPIPE from grep | head under pipefail): $out"; fail=1
    return
  fi
  if [ "$want_ok" = 1 ]; then
    if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q "main-only OK"; then
      echo "PASS: $desc (exit 0, $out)"
    else
      echo "FAIL: $desc — wanted accept, got exit $rc: $out"; fail=1
    fi
  else
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q "$pattern"; then
      echo "PASS: $desc (exit $rc, $out)"
    else
      echo "FAIL: $desc — wanted refusal, got exit $rc: $out"; fail=1
    fi
  fi
}

run "tag on main is accepted" 1 v-on-main
run "tag on an unmerged commit is refused" 0 v-unmerged
run "missing tag is refused" 0 v-does-not-exist "could not resolve release tag"

run "jq missing: tag on main is accepted" 1 v-on-main "" "$nojq_bin"
run "jq missing: tag on an unmerged commit is refused" 0 v-unmerged "refusing: .*not on main" "$nojq_bin"
run "jq missing: missing tag is refused" 0 v-does-not-exist "could not resolve release tag" "$nojq_bin"

if [ "$fail" -ne 0 ]; then
  echo "FAILED"
  exit 1
fi
echo "ALL PASS"
