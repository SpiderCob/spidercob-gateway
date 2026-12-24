#!/usr/bin/env bash
# Drive an authenticated initialize against an unreachable HTTP upstream.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
port="${GATEWAY_E2E_FAILED_INITIALIZE_PORT:-18850}"
upstream_port="${GATEWAY_E2E_FAILED_INITIALIZE_UPSTREAM_PORT:-18851}"
base="http://127.0.0.1:${port}"
work_dir="$(mktemp -d)"
gw_pid=""

cleanup() {
	if [[ -n "$gw_pid" ]]; then
		kill "$gw_pid" 2>/dev/null || true
		wait "$gw_pid" 2>/dev/null || true
	fi
	rm -rf "$work_dir"
}
trap cleanup EXIT

# Require a refused connection, not a live HTTP server or an upstream timeout.
curl_status=0
curl -s --noproxy '*' --connect-timeout 1 -o /dev/null "http://127.0.0.1:${upstream_port}/" || curl_status=$?
if [[ "$curl_status" != 7 ]]; then
	echo "Expected an unreachable upstream on port ${upstream_port} (curl exit 7, got ${curl_status})" >&2
	exit 1
fi

(cd "$repo_root" && go build -o "$work_dir/spidercob" ./cmd/spidercob)
admin_password=$(openssl rand -hex 24)
client_secret=$(openssl rand -hex 24)
printf 'username,password,groups\nalice,%s,admin\n' "$admin_password" >"$work_dir/seed_users.csv"
cat >"$work_dir/config.json" <<EOF
{
  "listen": "127.0.0.1:${port}",
  "issuer": "${base}",
  "store_db_path": "${work_dir}/spidercob.db",
  "local_admin_group": "admin",
  "seed_users_csv_path": "${work_dir}/seed_users.csv",
  "dev_allow_all_policy": true,
  "nodes": [
    {"name": "offline", "transport": "streamable_http", "upstream_url": "http://127.0.0.1:${upstream_port}/"}
  ],
  "seed_agents": [
    {"client_id": "agt-caller", "client_secret": "${client_secret}", "name": "session-caller"}
  ]
}
EOF

"$work_dir/spidercob" -config "$work_dir/config.json" >"$work_dir/gateway.log" 2>&1 &
gw_pid=$!
for _ in $(seq 1 50); do
	if curl -sf "${base}/healthz" >/dev/null; then
		break
	fi
	sleep 0.2
done
if ! kill -0 "$gw_pid" || ! curl -sf "${base}/healthz" >/dev/null; then
	cat "$work_dir/gateway.log" >&2
	exit 1
fi

cookie_jar="$work_dir/cookies.txt"
printf '{"username":"alice","password":"%s"}' "$admin_password" \
	| curl -fsS -o /dev/null -c "$cookie_jar" "${base}/admin/ui/session" --data-binary @-
token=$(printf 'grant_type=client_credentials&client_id=agt-caller&client_secret=%s&resource=offline' "$client_secret" \
	| curl -fsS "${base}/token" --data-binary @- \
	| sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
test -n "$token"

before=$(curl -fsS -b "$cookie_jar" "${base}/admin/sessions")
printf 'GET /admin/sessions before initialize: %s\n' "$before"
test "$before" = '[]'

status=$(curl -sS -o "$work_dir/initialize.body" -w '%{http_code}' "${base}/mcp/offline/" \
	-H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' \
	-d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}')
printf 'POST /mcp/offline/ initialize: HTTP %s\n' "$status"
cat "$work_dir/initialize.body"
test "$status" = '502'

after=$(curl -fsS -b "$cookie_jar" "${base}/admin/sessions")
printf 'GET /admin/sessions after initialize: %s\n' "$after"
if [[ "$after" != '[]' ]]; then
	echo 'FAIL: failed initialize left a live session' >&2
	exit 1
fi
echo 'PASS: failed initialize left no live session'
