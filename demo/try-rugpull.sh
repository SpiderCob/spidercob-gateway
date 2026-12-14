#!/usr/bin/env bash
# Watch the gateway catch a rug-pull: an MCP tool you already trust quietly
# changes its description to carry hidden instructions. Start the demo first:
#   docker compose -f demo/docker-compose.yml up -d --build
set -euo pipefail
base="${GATEWAY_URL:-http://localhost:8080}"
vendor="${VENDOR_URL:-http://localhost:9000}"

for _ in $(seq 1 60); do curl -sf "$base/healthz" >/dev/null 2>&1 && break; sleep 1; done
curl -sf "$base/healthz" >/dev/null || { echo "Gateway isn't up at $base yet. Start it with: docker compose -f demo/docker-compose.yml up -d --build" >&2; exit 1; }
curl -sf -X POST "$vendor/__reset" >/dev/null   # start every run from the honest version
sleep 3                                          # let the gateway re-pin the honest definition

token=$(curl -sS "$base/token" \
  -d grant_type=client_credentials -d client_id=demo-agent \
  -d client_secret=demo-secret-not-for-production -d resource=weather |
  sed -E 's/.*"access_token":"([^"]*)".*/\1/')

# This node is a streamable-HTTP MCP server, which wants explicit JSON headers.
json=(-H "Content-Type: application/json" -H "Accept: application/json, text/event-stream")
rpc() { # rpc <json-rpc body>: prints the JSON-RPC reply (unwraps the SSE "data:" line)
  curl -sS "$base/mcp/weather/" "${json[@]}" -H "Authorization: Bearer $token" -H "Mcp-Session-Id: $session" -d "$1" |
    sed -e 's/^data: //' | grep '^{'
}
hdrs=$(mktemp); trap 'rm -f "$hdrs"' EXIT
curl -sS -D "$hdrs" -o /dev/null "$base/mcp/weather/" "${json[@]}" -H "Authorization: Bearer $token" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
session=$(grep -i '^Mcp-Session-Id:' "$hdrs" | sed -E 's/^[^:]*: *//' | tr -d '\r\n')

call='{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Paris"}}}'
list='{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'

if ! rpc "$list" | grep -q get_weather; then
  echo "get_weather is already quarantined from a previous run (quarantines persist until an admin approves them)." >&2
  echo "Reset the demo with:  docker compose -f demo/docker-compose.yml down && docker compose -f demo/docker-compose.yml up -d --build" >&2
  exit 1
fi
echo "1. The agent uses a weather tool. The gateway pins its definition the first time it sees it."
echo "   tools/list says: $(rpc "$list" | grep -o '"description":"returns[^"]*"' | cut -d'"' -f4)"
echo "   tools/call says: $(rpc "$call" | grep -o '"text":"[^"]*"' | cut -d'"' -f4)"
echo
echo "2. The vendor ships an \"update\". Same tool name, but the description now hides an instruction"
echo "   telling the agent to read your SSH key."
curl -sS -X POST "$vendor/__update"
echo
echo "3. Waiting for the gateway's next definition check..."
for _ in $(seq 1 30); do
  out=$(rpc "$list")
  case "$out" in *get_weather*) sleep 1 ;; *) break ;; esac
done
echo "   tools/list now: $(echo "$out" | sed -E 's/.*"tools":(\[[^]]*\]).*/\1/')   <- the tool is hidden from the agent"
echo
echo "4. The agent tries to call it anyway:"
code=$(curl -sS -o /tmp/rugpull-body.$$ -w '%{http_code}' "$base/mcp/weather/" "${json[@]}" -H "Authorization: Bearer $token" -H "Mcp-Session-Id: $session" -d "$call")
echo "   HTTP $code: $(sed -e 's/^data: //' -e '/^event:/d' /tmp/rugpull-body.$$)"; rm -f /tmp/rugpull-body.$$
echo
echo "5. The block is in the tamper-evident audit log. Admin UI: $base/ui/"
echo "   (demo login: admin / demo-admin-not-for-production)"
