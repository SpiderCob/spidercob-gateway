#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
port="${GATEWAY_E2E_POLICY_RESTART_PORT:-18715}"
base="http://127.0.0.1:${port}"
work_dir="$(mktemp -d)"
gw_pid=""
fail=0

stop_gateway() {
	if [[ -n "$gw_pid" ]]; then
		kill "$gw_pid" 2>/dev/null || true
		wait "$gw_pid" 2>/dev/null || true
		gw_pid=""
	fi
}
trap 'stop_gateway; rm -rf "$work_dir"' EXIT

check() {
	local desc="$1" got="$2" want="$3"
	if [[ "$got" == "$want" ]]; then
		printf '  ok   - %s: %s\n' "$desc" "$got"
	else
		printf '  FAIL - %s: got %s; want %s\n' "$desc" "$got" "$want"
		fail=$((fail + 1))
	fi
}

write_config() {
	local db="$1" policies="$2"
	cat >"$work_dir/config.json" <<EOF
{
  "listen": "127.0.0.1:${port}",
  "issuer": "${base}",
  "store_db_path": "${work_dir}/${db}.db",
  "local_admin_group": "admin",
  "seed_users_csv_path": "${work_dir}/users.csv",
  "policies": ${policies}
}
EOF
}

start_gateway() {
	"$work_dir/gateway" -config "$work_dir/config.json" >"$work_dir/gateway.log" 2>&1 &
	gw_pid=$!
	for _ in $(seq 1 50); do
		if curl -fsS "${base}/healthz" >/dev/null 2>&1; then
			local status
			status=$(printf '{"username":"alice","password":"%s"}' "$admin_password" |
				curl -fsS -o /dev/null -w '%{http_code}' -c "$work_dir/cookies" \
					-X POST "${base}/admin/ui/session" --data-binary @-)
			[[ "$status" == 201 ]]
			return
		fi
		sleep 0.2
	done
	echo "gateway never became healthy; log:" >&2
	cat "$work_dir/gateway.log" >&2
	exit 1
}

get_policies() {
	curl -fsS -b "$work_dir/cookies" "${base}/admin/policies"
}

put_policies() {
	curl -sS -o /dev/null -w '%{http_code}' -b "$work_dir/cookies" \
		-X PUT "${base}/admin/policies" -H 'Content-Type: application/json' --data "$1"
}

(cd "$repo_root" && go build -o "$work_dir/gateway" ./cmd/spidercob)
admin_password=$(openssl rand -hex 24)
(umask 077; printf 'username,password,groups\nalice,%s,admin\n' "$admin_password" >"$work_dir/users.csv")
allow='[{"group":"admin","node":"echo","rule_type":"allow"}]'
deny='[{"group":"admin","node":"echo","rule_type":"deny"}]'

echo "==> empty config, new DB"
write_config no-config-policies '[]'
start_gateway
check "GET on fresh DB" "$(get_policies)" '[]'
check "PUT admin rule" "$(put_policies "$deny")" 204
check "GET before restart" "$(get_policies)" "$deny"
stop_gateway
start_gateway
check "GET after restart with same DB and empty config" "$(get_policies)" "$deny"
stop_gateway

echo "==> config-backed rules, new DB"
write_config configured "$allow"
start_gateway
check "GET on fresh DB seeded from config" "$(get_policies)" "$allow"
check "PUT invalid rule" "$(put_policies '[{"group":"admin","node":"echo","rule_type":"invalid"}]')" 400
check "GET after rejected PUT" "$(get_policies)" "$allow"
check "PUT JSON null" "$(put_policies 'null')" 400
check "GET after rejected null PUT" "$(get_policies)" "$allow"
stop_gateway
write_config configured "$deny"
start_gateway
check "GET reflects config change before any successful PUT" "$(get_policies)" "$deny"
check "PUT edits config-backed rule" "$(put_policies "$allow")" 204
check "GET edited rule before restart" "$(get_policies)" "$allow"
stop_gateway
start_gateway
check "GET edited rule after restart with unchanged config" "$(get_policies)" "$allow"
check "PUT clears rules" "$(put_policies '[]')" 204
check "GET cleared rules before restart" "$(get_policies)" '[]'
stop_gateway
start_gateway
check "GET cleared rules after restart with non-empty config" "$(get_policies)" '[]'

echo "==> ${fail} failed"
[[ "$fail" == 0 ]]
