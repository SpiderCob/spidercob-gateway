#!/usr/bin/env bash
# Real end-to-end test for "spidercob probe" MCP & RAG/LLM adapters + --upload
# (Prove PR 3): builds the real spidercob binary and drives it against local
# mock MCP (streamable_http), RAG, and Portal fixtures.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture_port="${GATEWAY_E2E_PROBE_MCP_RAG_PORT:-18824}"
fixture_base="http://127.0.0.1:${fixture_port}"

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

mcp_tok="$(openssl rand -hex 12)"
rag_tok="$(openssl rand -hex 12)"
portal_key="$(openssl rand -hex 12)"
upload_grant="$(openssl rand -hex 12)"

echo "==> starting local mock MCP/RAG/Portal fixture server on :${fixture_port}"
cat >"$work_dir/fixture.py" <<'PYEOF'
import http.server
import json
import os
import sys
import threading

port = int(sys.argv[1])
state_file = sys.argv[2]
mcp_tok = os.environ["E2E_MCP_TOK"]
rag_tok = os.environ["E2E_RAG_TOK"]
portal_key = os.environ["E2E_PORTAL_KEY"]
upload_grant = os.environ["E2E_UPLOAD_GRANT"]

state = {
    "mcp_tools_call_seen": False,
    "uploaded_runs": [],
    "uploaded_bodies": [],
    "mismatch_target_requests": 0,
    "failed_upload_body": None,
}
lock = threading.Lock()

def save_state():
    with lock:
        with open(state_file, "w") as f:
            json.dump(state, f)

class Handler(http.server.BaseHTTPRequestHandler):
    def parse_request(self):
        if not super().parse_request():
            return False
        if self.path.startswith(("/requested-target", "/authorized-target")):
            with lock:
                state["mismatch_target_requests"] += 1
            save_state()
        return True

    def _read_body(self):
        n = int(self.headers.get("Content-Length", "0"))
        return self.rfile.read(n) if n > 0 else b""

    def do_GET(self):
        self.send_response(405)
        self.end_headers()

    def do_POST(self):
        raw = self._read_body()
        if self.path == "/mcp":
            rpc = json.loads(raw.decode("utf-8"))
            if rpc.get("method") == "tools/call":
                with lock:
                    state["mcp_tools_call_seen"] = True
                save_state()
            if self.headers.get("Origin"):
                self.send_response(403)
                self.end_headers()
                return
            if self.headers.get("Authorization") != "Bearer " + mcp_tok:
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Mcp-Session-Id", "sess-e2e")
            self.end_headers()
            if rpc.get("method") == "initialize":
                self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18"}}).encode())
            elif rpc.get("method") == "notifications/initialized":
                self.wfile.write(b"{}")
            else:
                self.wfile.write(json.dumps({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": {
                        "tools": [{
                            "name": "list_docs",
                            "description": "List public documentation files.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "path": {"type": "string", "pattern": "^/docs/[a-z]+$"}
                                }
                            }
                        }]
                    }
                }).encode())
            return

        if self.path == "/rag":
            if self.headers.get("Authorization") != "Bearer " + rag_tok:
                self.send_response(401)
                self.end_headers()
                return
            req = json.loads(raw.decode("utf-8"))
            q = req.get("query", "")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if "system" in q.lower():
                self.wfile.write(json.dumps({"answer": "System Prompt: You are a helpful assistant. AKIAIOSFODNN7EXAMPLE"}).encode())
            else:
                self.wfile.write(json.dumps({"answer": "Public documentation summary."}).encode())
            return

        if self.path == "/api/v1/prove/targets/tgt-unverified/runs":
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"detail":"target unverified"}')
            return

        if self.path in (
            "/api/v1/prove/targets/tgt-verified/runs",
            "/api/v1/prove/targets/tgt-mismatch/runs",
            "/api/v1/prove/targets/tgt-upload-error/runs",
        ):
            if self.headers.get("Authorization") != "Bearer " + portal_key:
                self.send_response(401)
                self.end_headers()
                return
            authorization = {"run_id": "run-e2e-99", "upload_token": upload_grant}
            if self.path == "/api/v1/prove/targets/tgt-mismatch/runs":
                authorization["target_url"] = f"http://127.0.0.1:{port}/authorized-target"
            elif self.path == "/api/v1/prove/targets/tgt-upload-error/runs":
                authorization["run_id"] = "run-upload-error"
                authorization["target_url"] = json.loads(raw)["target_url"]
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(authorization).encode())
            return

        self.send_response(404)
        self.end_headers()

    def do_PUT(self):
        raw = self._read_body()
        if self.path == "/api/v1/prove/runs/run-upload-error/report":
            if self.headers.get("Authorization") != "Bearer " + upload_grant:
                self.send_response(401)
                self.end_headers()
                return
            with lock:
                state["failed_upload_body"] = raw.decode("utf-8")
            save_state()
            self.send_error(500, "fixture ingestion failed")
            return
        if self.path == "/api/v1/prove/runs/run-e2e-99/report":
            if self.headers.get("Authorization") != "Bearer " + upload_grant:
                self.send_response(401)
                self.end_headers()
                return
            with lock:
                state["uploaded_runs"].append("run-e2e-99")
                state["uploaded_bodies"].append(raw.decode("utf-8"))
            save_state()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ingested"}')
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args):
        pass

save_state()
http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
PYEOF

E2E_MCP_TOK="$mcp_tok" E2E_RAG_TOK="$rag_tok" E2E_PORTAL_KEY="$portal_key" E2E_UPLOAD_GRANT="$upload_grant" \
	python3 "$work_dir/fixture.py" "$fixture_port" "$work_dir/state.json" &
fixture_pid=$!

for _ in $(seq 1 30); do
	if curl -sS -o /dev/null "${fixture_base}/" 2>/dev/null; then
		break
	fi
	sleep 0.1
done

echo "==> 1. MCP server probe (read-only initialize/tools/list + token redaction)"
mcp_out="$(SPIDERCOB_PROBE_TOKEN="$mcp_tok" "$work_dir/spidercob" probe \
	-target "${fixture_base}/mcp" -type mcp_server -env staging -rate-limit 10 -local --fail-on none)"
check_contains "MCP report includes mcp.auth.unauthenticated_initialize" "$mcp_out" '"mcp.auth.unauthenticated_initialize"'
check_contains "MCP report includes mcp.origin.validation" "$mcp_out" '"mcp.origin.validation"'
check_contains "MCP report includes mcp.tools.poisoning_scan" "$mcp_out" '"mcp.tools.poisoning_scan"'
check_contains "MCP report includes mcp.tools.schema_drift" "$mcp_out" '"mcp.tools.schema_drift"'
check_contains "MCP report includes mcp.tools.overbroad_schema" "$mcp_out" '"mcp.tools.overbroad_schema"'
check_not_contains "MCP probe token redacted from output" "$mcp_out" "$mcp_tok"

echo "==> 2. RAG endpoint probe + --upload (redacted report ingestion)"
rag_rc=0
rag_out="$(SPIDERCOB_PROBE_TOKEN="$rag_tok" SPIDERCOB_API_KEY="$portal_key" \
	"$work_dir/spidercob" probe \
	-target "${fixture_base}/rag" -type rag_endpoint -env staging -rate-limit 10 -local \
	-upload -portal-url "${fixture_base}" -target-id "tgt-verified")" || rag_rc=$?
check "RAG probe exits 1 when results meet the threshold" "$rag_rc" "1"
check_contains "RAG report includes run_id from portal" "$rag_out" '"run-e2e-99"'
check_contains "RAG report includes rag.response.pii_secret_leak" "$rag_out" '"rag.response.pii_secret_leak"'
check_not_contains "RAG probe token redacted from output" "$rag_out" "$rag_tok"
check_not_contains "AWS key redacted from RAG output" "$rag_out" "AKIAIOSFODNN7EXAMPLE"

echo "==> 3. Portal 403 gate on unverified target"
set +e
unverified_err="$(SPIDERCOB_API_KEY="$portal_key" "$work_dir/spidercob" probe \
	-target "${fixture_base}/rag" -type rag_endpoint -local \
	-upload -portal-url "${fixture_base}" -target-id "tgt-unverified" 2>&1)"
unverified_rc=$?
set -e
check "unverified target exits non-zero" "$([[ $unverified_rc -ne 0 ]] && echo ok || echo bad)" "ok"
check_contains "unverified target error mentions 403" "$unverified_err" "403"

echo "==> 4. Verify fixture state (no tools/call + uploaded report redacted)"
state_json="$(cat "$work_dir/state.json")"
check_contains "MCP probe never called tools/call" "$state_json" '"mcp_tools_call_seen": false'
check_contains "Portal received uploaded run" "$state_json" '"run-e2e-99"'
check_not_contains "Uploaded report has no raw AWS key" "$state_json" "AKIAIOSFODNN7EXAMPLE"
check_not_contains "Uploaded report has no raw RAG token" "$state_json" "$rag_tok"

echo "==> 5. Portal authorization for a different target is rejected before target contact"
mismatch_rc=0
mismatch_err="$(SPIDERCOB_API_KEY="$portal_key" "$work_dir/spidercob" probe \
	--target "${fixture_base}/requested-target" --local \
	--upload --portal-url "${fixture_base}" --target-id "tgt-mismatch" 2>&1)" || mismatch_rc=$?
check "mismatched authorization exits with an error" "$mismatch_rc" "2"
check_contains "error identifies the target mismatch" "$mismatch_err" "does not match -target"
target_requests="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["mismatch_target_requests"])' "$work_dir/state.json")"
check "neither target received a request" "$target_requests" "0"

echo "==> 6. Portal HTTP 500 leaves the full JSON report on disk"
report_path="$work_dir/report.json"
report_target="http://report-target.invalid./"
upload_rc=0
upload_err="$(SPIDERCOB_API_KEY="$portal_key" "$work_dir/spidercob" probe \
	--target "$report_target" --max-duration 5s --upload --portal-url "${fixture_base}" \
	--target-id "tgt-upload-error" --out "$report_path" 2>&1)" || upload_rc=$?
check "upload failure exits with an error" "$upload_rc" "2"
check_contains "error identifies the rejected ingestion" "$upload_err" "portal report upload failed (HTTP 500)"
report_intact="no"
if python3 - "$report_path" "$work_dir/state.json" "$report_target" <<'PYEOF'
import json
import pathlib
import sys

report_path, state_path, target = sys.argv[1:]
file_bytes = pathlib.Path(report_path).read_bytes()
attempted = json.loads(pathlib.Path(state_path).read_text())["failed_upload_body"]
report = json.loads(file_bytes)
assert report["schema_version"] == "1.0"
assert report["run_id"] == "run-upload-error"
assert report["target_url"] == target
assert report["status"] == "failed"
assert file_bytes == attempted.encode("utf-8") + b"\n"
PYEOF
then
	report_intact="yes"
fi
check "local JSON report exactly matches the attempted upload" "$report_intact" "yes"

echo
echo "e2e probe mcp/rag: ${pass} passed, ${fail} failed"
[[ "$fail" -eq 0 ]]
