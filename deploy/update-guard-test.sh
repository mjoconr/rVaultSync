#!/usr/bin/env bash
# Test for the main-only guard in deploy/update.sh.
# A stub GitHub API serves tag -> commit and compare status; --check-main must
# accept a tag on main and refuse an unmerged/missing tag. Nothing is installed
# and no service is touched.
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
ROUTES = {
    "/repos/test/repo/commits/v-on-main": {"sha": ON_MAIN},
    f"/repos/test/repo/compare/{ON_MAIN}...main": {"status": "ahead", "ahead_by": 3},
    "/repos/test/repo/commits/v-unmerged": {"sha": UNMERGED},
    f"/repos/test/repo/compare/{UNMERGED}...main": {"status": "diverged", "ahead_by": 1, "behind_by": 2},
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

fail=0
run() {
  local desc="$1" want_ok="$2" tag="$3" pattern="${4:-refusing: .*not on main}"
  local out rc=0
  out="$(RVAULT_SYNC_UPDATE_REPO=test/repo RVAULT_SYNC_UPDATE_GITHUB_API="http://127.0.0.1:$port" \
         bash "$script" --check-main "$tag" 2>&1)" || rc=$?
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

if [ "$fail" -ne 0 ]; then
  echo "FAILED"
  exit 1
fi
echo "ALL PASS"
