#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
port="${GATEWAY_E2E_UI_PORT:?Playwright must set GATEWAY_E2E_UI_PORT}"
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
trap 'exit 130' INT
trap 'exit 143' TERM

(cd "$repo_root/web" && npm run build)
(cd "$repo_root" && go build -o "$work_dir/spidercob" ./cmd/spidercob)
(cd "$repo_root" && go build -o "$work_dir/echoserver" ./internal/proxy/stdioadapter/testdata/echoserver)

cat >"$work_dir/seed_users.csv" <<'EOF'
username,password,groups
e2e-admin,local-ui-fixture,admin
EOF

cat >"$work_dir/config.json" <<EOF
{
  "listen": "127.0.0.1:${port}",
  "issuer": "http://127.0.0.1:${port}",
  "store_db_path": "spidercob.db",
  "local_admin_group": "admin",
  "seed_users_csv_path": "seed_users.csv",
  "nodes": [
    { "name": "echo", "transport": "stdio", "command": "./echoserver" }
  ],
  "seed_agents": [
    {
      "client_id": "agt-ui-session",
      "client_secret": "local-session-fixture",
      "name": "UI session fixture",
      "groups": ["session-fixtures"]
    }
  ],
  "policies": [
    { "group": "session-fixtures", "node": "echo", "rule_type": "allow", "methods": ["initialize"] },
    { "group": "session-fixtures", "node": "failing", "rule_type": "allow", "methods": ["initialize"] }
  ]
}
EOF

(cd "$work_dir" && exec ./spidercob -config config.json) &
gw_pid=$!
wait "$gw_pid"
