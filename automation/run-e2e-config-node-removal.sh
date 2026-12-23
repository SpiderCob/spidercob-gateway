#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
port="${GATEWAY_E2E_CONFIG_NODE_REMOVAL_PORT:-18170}"
snoop_port="${GATEWAY_E2E_CONFIG_NODE_REMOVAL_SNOOP_PORT:-18171}"
base="http://127.0.0.1:${port}"
work_dir="$(mktemp -d)"
gw_pid=""
snoop_pid=""

stop_gateway() {
	if [[ -n "$gw_pid" ]]; then
		kill "$gw_pid" 2>/dev/null || true
		wait "$gw_pid" 2>/dev/null || true
		gw_pid=""
	fi
}

cleanup() {
	stop_gateway
	if [[ -n "$snoop_pid" ]]; then
		kill "$snoop_pid" 2>/dev/null || true
		wait "$snoop_pid" 2>/dev/null || true
	fi
	rm -rf "$work_dir"
}
trap cleanup EXIT

start_gateway() {
	"$work_dir/spidercob-gateway" -config "$work_dir/config.json" >"$work_dir/gateway.log" 2>&1 &
	gw_pid=$!
	for _ in $(seq 1 50); do
		if curl -sf "${base}/healthz" >/dev/null 2>&1; then
			return
		fi
		sleep 0.2
	done
	cat "$work_dir/gateway.log" >&2
	return 1
}

fail=0
check() {
	local desc="$1" got="$2" want="$3"
	if [[ "$got" == "$want" ]]; then
		echo "  ok   - $desc (HTTP $got)"
	else
		echo "  FAIL - $desc (got HTTP $got, want HTTP $want)"
		fail=$((fail + 1))
	fi
}

mint() {
	curl -sS -o "$work_dir/token.json" -w '%{http_code}' -X POST "${base}/token" \
		--data-urlencode "grant_type=client_credentials" \
		--data-urlencode "client_id=agt-spidersnoop-backend" \
		--data-urlencode "client_secret=integration-secret" \
		--data-urlencode "resource=$1"
}

access_token() {
	sed -nE 's/.*"access_token":"([^"]+)".*/\1/p' "$work_dir/token.json"
}

initialize() {
	curl -sS -o /dev/null -w '%{http_code}' -X POST "${base}/mcp/$1/" \
		-H "Authorization: Bearer $2" \
		-d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
}

echo "==> building gateway, stdio MCP echo server, and admin introspection fixture"
(cd "$repo_root" && go build -o "$work_dir/spidercob-gateway" ./cmd/spidercob)
(cd "$repo_root" && go build -o "$work_dir/echoserver" ./internal/proxy/stdioadapter/testdata/echoserver)
(cd "$repo_root" && go build -o "$work_dir/fakespidersnoop" ./internal/adminapi/testdata/fakespidersnoop)
"$work_dir/fakespidersnoop" "127.0.0.1:${snoop_port}" >"$work_dir/snoop.log" 2>&1 &
snoop_pid=$!

write_config() {
	cat >"$work_dir/config.json" <<EOF
{
  "listen": "127.0.0.1:${port}",
  "issuer": "${base}",
  "store_db_path": "${work_dir}/spidercob.db",
  "dev_allow_all_policy": true,
  "nodes": [$1],
  "seed_agents": [
    { "client_id": "agt-spidersnoop-backend", "client_secret": "integration-secret", "name": "spider-snoop-backend" }
  ],
  "admin_integration_client_ids": ["agt-spidersnoop-backend"],
  "spider_snoop_base_url": "http://127.0.0.1:${snoop_port}"
}
EOF
}

echo "==> starting with config-echo in config.json"
write_config "{\"name\":\"config-echo\",\"transport\":\"stdio\",\"command\":\"${work_dir}/echoserver\"}"
start_gateway
check "config node token mints" "$(mint config-echo)" 200
config_token=$(access_token)
check "config node initializes" "$(initialize config-echo "$config_token")" 200

check "admin token mints" "$(mint _admin)" 200
admin_token=$(access_token)
create_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${base}/admin/nodes" \
	-H "Authorization: Bearer ${admin_token}" \
	-H "X-Spidercob-Admin-Session: integration-session" \
	-d "{\"name\":\"admin-echo\",\"transport\":\"stdio\",\"command\":\"${work_dir}/echoserver\"}")
check "admin node is created via the API" "$create_status" 201

echo "==> removing config-echo from config.json and restarting against the same SQLite DB"
stop_gateway
write_config ""
start_gateway
mint_status=$(mint config-echo)
check "removed config node no longer mints" "$mint_status" 400
if [[ "$mint_status" == 200 ]]; then
	config_token=$(access_token)
fi
check "removed config node no longer initializes" "$(initialize config-echo "$config_token")" 404
check "admin node still mints after restart" "$(mint admin-echo)" 200
node_token=$(access_token)
check "admin node still initializes after restart" "$(initialize admin-echo "$node_token")" 200

echo "==> ${fail} failed"
[[ "$fail" -eq 0 ]]
