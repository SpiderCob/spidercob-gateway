#!/usr/bin/env bash
# Keeps the one-command demo honest: builds the gateway and demo/leakyserver,
# runs them with demo/config.json (paths rewritten for a local run, no
# Docker), and checks runtime admin login, request validation and redaction.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
port="${GATEWAY_E2E_PORT:-18087}"
base="http://127.0.0.1:${port}"
work_dir="$(mktemp -d)"
gw_pid=""
cleanup() {
	if [[ -n "$gw_pid" ]] && kill -0 "$gw_pid" 2>/dev/null; then
		kill "$gw_pid" 2>/dev/null || true
		wait "$gw_pid" 2>/dev/null || true
	fi
	rm -rf "$work_dir"
}
trap cleanup EXIT

pass=0
fail=0
check_contains() {
	if [[ "$2" == *"$3"* ]]; then echo "  ok   - $1"; pass=$((pass + 1)); else echo "  FAIL - $1 (expected: $3)"; fail=$((fail + 1)); fi
}
check_not_contains() {
	if [[ "$2" != *"$3"* ]]; then echo "  ok   - $1"; pass=$((pass + 1)); else echo "  FAIL - $1 (must not contain: $3)"; fail=$((fail + 1)); fi
}

echo "==> checking the demo image and Compose exposure"
port_mappings=$(sed -nE 's/^[[:space:]]*ports:[[:space:]]*\["([^"]+)"\]$/\1/p' "$repo_root/demo/docker-compose.yml")
if [[ "$port_mappings" == $'127.0.0.1:8080:8080\n127.0.0.1:9000:9000' ]]; then
	echo "  ok   - demo ports bind only to loopback"
	pass=$((pass + 1))
else
	echo "  FAIL - demo ports must bind only to loopback"
	fail=$((fail + 1))
fi
if [[ ! -e "$repo_root/demo/users.csv" ]] && ! grep -Ei '^[[:space:]]*COPY[[:space:]].*\.csv' "$repo_root/demo/Dockerfile" >/dev/null; then
	echo "  ok   - no bundled admin credential file or Dockerfile copy"
	pass=$((pass + 1))
else
	echo "  FAIL - demo includes a bundled admin credential file or Dockerfile copy"
	fail=$((fail + 1))
fi
if (( fail )); then exit 1; fi

echo "==> creating runtime-only admin credentials"
admin_password=$(openssl rand -hex 24)
(umask 077; printf 'username,password,groups\nadmin,%s,admin\n' "$admin_password" >"$work_dir/users.csv")

echo "==> building gateway + demo/leakyserver"
(cd "$repo_root" && go build -o "$work_dir/spidercob" ./cmd/spidercob && go build -o "$work_dir/leakyserver" ./demo/leakyserver)
sed -e "s#\"/leakyserver\"#\"$work_dir/leakyserver\"#" -e "s#\"/users.csv\"#\"$work_dir/users.csv\"#" \
	-e "s#/tmp/spidercob-demo.db#$work_dir/demo.db#" -e "s#\":8080\"#\"127.0.0.1:${port}\"#" -e "s#localhost:8080#127.0.0.1:${port}#" \
	"$repo_root/demo/config.json" >"$work_dir/config.json"

echo "==> starting gateway with the demo config"
"$work_dir/spidercob" -config "$work_dir/config.json" >"$work_dir/gateway.log" 2>&1 &
gw_pid=$!

echo "==> demo/try.sh"
out=$(GATEWAY_URL="$base" "$repo_root/demo/try.sh" 2>&1) || { echo "$out"; cat "$work_dir/gateway.log"; exit 1; }
check_contains "AWS key redacted" "$out" "AWS_ACCESS_KEY_ID=[REDACTED:aws-access-key]"
check_contains "test card redacted" "$out" "BILLING_TEST_CARD=[REDACTED:credit-card]"
check_not_contains "raw AWS key never shown" "$out" "AKIA""IOSFODNN7EXAMPLE"
check_not_contains "raw card never shown" "$out" "4111 1111"
check_contains "harmless line passes through" "$out" "LOG_LEVEL=info"

echo "==> checking the runtime-seeded admin login"
login_status=$(printf '{"username":"admin","password":"%s"}' "$admin_password" | \
	curl -sS -w '%{http_code}' -o /dev/null --data-binary @- "$base/admin/ui/session")
check_contains "generated admin password works" "|$login_status|" "|201|"

echo "==> checking JSON-RPC key validation with the real demo MCP server"
token=$(curl -fsS "$base/token" -d grant_type=client_credentials -d client_id=demo-agent \
	-d client_secret=demo-secret-not-for-production -d resource=leaky | sed -E 's/.*"access_token":"([^"]*)".*/\1/')
curl -fsS -D "$work_dir/headers" -o /dev/null "$base/mcp/leaky/" -H "Authorization: Bearer $token" \
	-d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
session=$(sed -nE 's/^[Mm]cp-[Ss]ession-[Ii]d:[[:space:]]*([^[:space:]]+).*$/\1/p' "$work_dir/headers")
[[ -n "$session" ]]
rpc_status=$(curl -sS -w '%{http_code}' -o /dev/null "$base/mcp/leaky/" \
	-H "Authorization: Bearer $token" -H "Mcp-Session-Id: $session" \
	-d '{"jsonrpc":"2.0","id":2,"METHOD":"ping"}')
check_contains "noncanonical RPC key rejected" "|$rpc_status|" "|400|"

echo
echo "==> ${pass} passed, ${fail} failed"
[[ "$fail" -eq 0 ]]
