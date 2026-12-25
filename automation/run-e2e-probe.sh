#!/usr/bin/env bash
# Real end-to-end test for "spidercob probe" (Prove PR 2):
# Builds the real spidercob binary and drives it against a local Python
# fixture HTTP server covering:
#   1. Normal host & web_api runs (redacted JSON report v1 + X-SpiderCob-Probe audit header)
#   2. Per-request timeout handling
#   3. Cross-host redirect refusal (redirect target never hit)
#   4. SSRF / private-IP / loopback blocking without --local / --allow-private-ip
#   5. Token redaction (SPIDERCOB_PROBE_TOKEN / SPIDERCOB_PROBE_TOKEN_B stripped from stdout JSON & curl PoCs)
#   6. Clean abort on 3 consecutive 429 responses with no empty check status
#   7. CLI discoverability, route opt-in and distinct exit codes for findings, reachability and TLS
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture_port="${GATEWAY_E2E_PROBE_PORT:-18820}"
redir_port="${GATEWAY_E2E_PROBE_REDIR_PORT:-18821}"
fixture_base="http://127.0.0.1:${fixture_port}"
redir_base="http://127.0.0.1:${redir_port}"

work_dir="$(mktemp -d)"
fixture_pid=""

cleanup() {
	if [[ -n "$fixture_pid" ]] && kill -0 "$fixture_pid" 2>/dev/null; then
		kill "$fixture_pid" 2>/dev/null || true
		wait "$fixture_pid" 2>/dev/null || true
	fi
	rm -rf "$work_dir"
}
trap cleanup EXIT

pass=0
fail=0

check() {
	local desc="$1" got="$2" want="$3"
	if [[ "$got" == "$want" ]]; then
		echo "  ok   - $desc"
		pass=$((pass + 1))
	else
		echo "  FAIL - $desc (got: $got, want: $want)"
		fail=$((fail + 1))
	fi
}

check_contains() {
	local desc="$1" haystack="$2" needle="$3"
	if [[ "$haystack" == *"$needle"* ]]; then
		echo "  ok   - $desc"
		pass=$((pass + 1))
	else
		echo "  FAIL - $desc (expected to find: $needle)"
		fail=$((fail + 1))
	fi
}

check_not_contains() {
	local desc="$1" haystack="$2" needle="$3"
	if [[ "$haystack" != *"$needle"* ]]; then
		echo "  ok   - $desc"
		pass=$((pass + 1))
	else
		echo "  FAIL - $desc (must NOT contain: $needle)"
		fail=$((fail + 1))
	fi
}

echo "==> building the real spidercob binary"
(cd "$repo_root" && go build -o "$work_dir/spidercob" ./cmd/spidercob)

echo "==> starting local fixture HTTP servers on :${fixture_port} and :${redir_port}"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
	-keyout "$work_dir/tls.key" -out "$work_dir/tls.crt" >/dev/null 2>&1
cat >"$work_dir/fixture.py" <<'PYEOF'
import http.server
import json
import pathlib
import socket
import ssl
import sys
import threading
import time

fixture_port = int(sys.argv[1])
redir_port = int(sys.argv[2])
directory = pathlib.Path(sys.argv[3])
state_file = directory / "state.json"

state = {"audit_headers": [], "redir_hits": 0}
lock = threading.Lock()

def save_state():
    with lock:
        with open(state_file, "w") as f:
            json.dump(state, f)

class RedirHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with lock:
            state["redir_hits"] += 1
        save_state()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"should-not-be-reached")
    def log_message(self, *args):
        pass

class FixtureHandler(http.server.BaseHTTPRequestHandler):
    def _record_audit(self):
        hdr = self.headers.get("X-SpiderCob-Probe", "")
        if hdr:
            with lock:
                state["audit_headers"].append(hdr)
            save_state()

    def do_OPTIONS(self):
        self._record_audit()
        self.send_response(204)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.end_headers()

    def do_HEAD(self):
        self._record_audit()
        if self.path.startswith("/api/"):
            self.send_response(401)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        self._record_audit()
        if self.path.startswith("/slow"):
            time.sleep(0.5)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"slow-ok")
            return
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{redir_port}/secret")
            self.end_headers()
            return
        if self.path.startswith("/ratelimit"):
            self.send_response(429)
            self.end_headers()
            self.wfile.write(b"rate limited")
            return
        if self.path == "/public":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"public":true}')
            return
        if self.path.startswith("/api/"):
            self.send_header_common = True
            auth = self.headers.get("Authorization", "")
            if "not-a-valid-uuid" in self.path:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"invalid id","echo":"e2e_secret_token_A_123"}')
                return
            if not auth:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if "e2e_secret_token_A_123" in auth:
                self.wfile.write(b'{"account":"A"}')
            else:
                self.wfile.write(b'{"account":"B"}')
            return

        self.send_response(200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass

save_state()
s1 = http.server.ThreadingHTTPServer(("127.0.0.1", fixture_port), FixtureHandler)
s2 = http.server.ThreadingHTTPServer(("127.0.0.1", redir_port), RedirHandler)
tls_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls_context.load_cert_chain(directory / "tls.crt", directory / "tls.key")
tls_server.socket = tls_context.wrap_socket(tls_server.socket, server_side=True)
refused = socket.socket()
refused.bind(("127.0.0.1", 0))  # Reserve a port without listening on it.
(directory / "ports").write_text(f"{tls_server.server_port} {refused.getsockname()[1]}\n")
for server in (s2, tls_server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
s1.serve_forever()
PYEOF

python3 "$work_dir/fixture.py" "$fixture_port" "$redir_port" "$work_dir" &
fixture_pid=$!

for _ in $(seq 1 30); do
	if curl -sf "${fixture_base}/" >/dev/null 2>&1; then
		break
	fi
	sleep 0.1
done
read -r tls_port refused_port <"$work_dir/ports"

echo "==> 1. SSRF / private-IP & loopback blocking without --local / --allow-private-ip"
if "$work_dir/spidercob" probe -target "http://169.254.169.254/latest/meta-data/" >/dev/null 2>&1; then
	check "metadata IP blocked without --allow-private-ip" "allowed" "blocked"
else
	check "metadata IP blocked without --allow-private-ip" "blocked" "blocked"
fi

if "$work_dir/spidercob" probe -target "${fixture_base}/" >/dev/null 2>&1; then
	check "loopback blocked without --local" "allowed" "blocked"
else
	check "loopback blocked without --local" "blocked" "blocked"
fi

echo "==> 2. Normal host probe with --local"
host_out="$("$work_dir/spidercob" probe -target "${fixture_base}/" -type host -env staging -rate-limit 10 -local -run-id e2e-host-1)"
check_contains "host report schema_version 1.0" "$host_out" '"schema_version": "1.0"'
check_contains "host report status completed" "$host_out" '"status": "completed"'
check_contains "host report local_unverified true" "$host_out" '"local_unverified": true'
state_json="$(cat "$work_dir/state.json")"
check_contains "fixture received X-SpiderCob-Probe audit header" "$state_json" 'safe-mode; run=e2e-host-1'

echo "==> 3. Normal web_api probe with token redaction"
api_out="$(SPIDERCOB_PROBE_TOKEN="e2e_secret_token_A_123" SPIDERCOB_PROBE_TOKEN_B="e2e_secret_token_B_456" \
	"$work_dir/spidercob" probe -target "${fixture_base}" -type web_api -env staging -rate-limit 10 -local -route /api/v1/account -object-route /api/v1/account -run-id e2e-api-1)"
check_contains "web_api report status completed" "$api_out" '"status": "completed"'
check_contains "web_api report has redacted token placeholder" "$api_out" '$SPIDERCOB_PROBE_TOKEN'
check_not_contains "web_api report does not leak token A" "$api_out" "e2e_secret_token_A_123"
check_not_contains "web_api report does not leak token B" "$api_out" "e2e_secret_token_B_456"

echo "==> 4. Cross-host redirect refusal"
"$work_dir/spidercob" probe -target "${fixture_base}/redirect" -type host -env staging -rate-limit 10 -local -run-id e2e-redir-1 >/dev/null
redir_hits="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["redir_hits"])' "$work_dir/state.json")"
check "cross-host redirect target never hit" "$redir_hits" "0"

echo "==> 5. Per-request timeout handling"
timeout_out="$("$work_dir/spidercob" probe -target "${fixture_base}/slow" -type host -env staging -rate-limit 10 -timeout 150ms -local -run-id e2e-timeout-1)"
check_contains "timeout probe records error status on slow endpoint" "$timeout_out" '"status": "error"'

echo "==> 6. Clean abort on 3 consecutive 429 responses"
probe_rate_limited() {
	"$work_dir/spidercob" probe -target "${fixture_base}/ratelimit" -type host -env staging -rate-limit 10 -local -run-id e2e-429-1 "$@"
}

rl_exit=0
rl_out="$(probe_rate_limited)" || rl_exit=$?
check "429 probe exits 5" "$rl_exit" "5"
check_contains "429 probe aborts cleanly with aborted_rate_limited" "$rl_out" '"status": "aborted_rate_limited"'
rl_statuses_valid="$(python3 -c 'import json, sys; results = json.load(sys.stdin)["results"]; print(bool(results) and all(r["status"] in {"pass", "fail", "unverified", "skipped", "error"} for r in results))' <<<"$rl_out")"
check "429 probe records valid status for every result" "$rl_statuses_valid" "True"
rl_results="$(python3 -c '
import json, sys
report = json.load(sys.stdin)
for result in report["results"]:
    print(result["check_id"], result["status"])
print(report["summary_counts"]["fail"], report["summary_counts"]["skipped"])
' <<<"$rl_out")"
check "429 stdout report preserves partial results and summary" "$rl_results" \
	$'host.tls.certificate skipped\nhost.http.security_headers fail\nhost.http.banner_exposure skipped\n1 2'

rl_file_exit=0
probe_rate_limited --fail-on none --out "$work_dir/rate-limited.json" || rl_file_exit=$?
check "429 probe exits 5 even with --fail-on none and --out" "$rl_file_exit" "5"
rl_reports_match="$(python3 -c '
import json, sys
with open(sys.argv[1]) as f:
    file_report = json.load(f)
stdout_report = json.load(sys.stdin)
for report in (file_report, stdout_report):
    del report["started_at"], report["completed_at"]
print(file_report == stdout_report)
' "$work_dir/rate-limited.json" <<<"$rl_out")"
check "429 --out report preserves the same partial JSON as stdout" "$rl_reports_match" "True"

echo "==> 7. Probe help, route opt-in and exit codes"
check_contains "global help lists probe" "$("$work_dir/spidercob" --help)" '  probe '

check_status() {
	python3 -c 'import json, sys; print(next(r["status"] for r in json.load(sys.stdin)["results"] if r["check_id"] == sys.argv[1]))' "$1"
}

probe_public() {
	SPIDERCOB_PROBE_TOKEN="fixture-a" SPIDERCOB_PROBE_TOKEN_B="fixture-b" \
		"$work_dir/spidercob" probe -target "${fixture_base}/public" -type web_api -env staging -rate-limit 10 -local "$@"
}

default_exit=0
public_out="$(probe_public -route /public)" || default_exit=$?
check "default threshold exits 1 for a high finding" "$default_exit" "1"
check "public -route does not enable cross-account read" "$(check_status api.authz.cross_account_read <<<"$public_out")" "skipped"
critical_exit=0
probe_public -route /public --fail-on critical >/dev/null || critical_exit=$?
check "critical threshold ignores high findings" "$critical_exit" "0"
high_exit=0
probe_public -route /public --fail-on high -out "$work_dir/findings.json" || high_exit=$?
check "explicit high threshold exits 1 after writing -out" "$high_exit" "1"
check "findings report is available in -out" "$(check_status api.auth.unauthenticated_access <"$work_dir/findings.json")" "fail"

no_routes_out="$(probe_public --fail-on none)"
check "no -route skips unauthenticated access check" "$(check_status api.auth.unauthenticated_access <<<"$no_routes_out")" "skipped"
check "no -route skips method override check" "$(check_status api.auth.method_override <<<"$no_routes_out")" "skipped"
check "no -object-route skips cross-account read check" "$(check_status api.authz.cross_account_read <<<"$no_routes_out")" "skipped"

invalid_exit=0
probe_public --fail-on typo >/dev/null 2>&1 || invalid_exit=$?
check "invalid fail-on threshold exits 2" "$invalid_exit" "2"

unreachable_exit=0
unreachable_out="$("$work_dir/spidercob" probe -target "http://127.0.0.1:$refused_port" -env staging -rate-limit 10 -local --fail-on none)" || unreachable_exit=$?
check "unreachable target exits 3 even with fail-on none" "$unreachable_exit" "3"
check "unreachable run status is failed" "$(python3 -c 'import json, sys; print(json.load(sys.stdin)["status"])' <<<"$unreachable_out")" "failed"

tls_exit=0
tls_out="$("$work_dir/spidercob" probe -target "https://127.0.0.1:$tls_port" -type web_api -env staging -rate-limit 10 -local --fail-on none)" || tls_exit=$?
check "untrusted TLS exits 4 even with fail-on none" "$tls_exit" "4"
check "bad TLS run status is failed" "$(python3 -c 'import json, sys; print(json.load(sys.stdin)["status"])' <<<"$tls_out")" "failed"

echo
echo "e2e-probe summary: ${pass} passed, ${fail} failed"
if [[ "$fail" -ne 0 ]]; then
	exit 1
fi
