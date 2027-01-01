# Spidercob Gateway

**Open-source guardrails for AI agents.**

Spidercob sits between your AI agents and the MCP servers they use. It stops agents leaking secrets and personal
data, blocks tools that change behind your back, and gives every agent a real identity. Free, Apache-2.0, one container.

![Demo: an agent's tool call returns a raw card number, the gateway redacts it, and the call shows up in the audit trail](docs/assets/demo.gif)

*An agent calls a tool that returns a raw card number. The gateway redacts it (`[REDACTED:credit-card]`) before it
reaches the agent, and the call appears in the tamper-evident audit log.*

## What it stops

- **Leaks.** Secrets (AWS keys, API tokens and other known formats), card numbers and SSNs are redacted in tool
  responses before your agent sees them. Unknown high-entropy secrets and hidden prompt-injection text (including
  homoglyph and zero-width tricks) are flagged, and your policy can block them. Email and phone detection is opt-in.
- **Tool rug-pulls.** Every tool's definition is pinned the first time it's seen. If an MCP server quietly changes a
  tool later, the tool is quarantined and hidden until you approve it again.
- **Anonymous agents.** No more shared static API keys: each agent gets its own short-lived, per-server token, and
  group policies decide which servers and tools it can use. Everything is denied until you allow it.

Every request, allowed or denied, lands in a hash-chained audit log. There's an admin UI at `/ui/`.

## See it in 30 seconds

```bash
git clone https://github.com/SpiderCob/spidercob-gateway && cd spidercob-gateway
export DEMO_USERS_CSV="$(mktemp)"
DEMO_ADMIN_PASSWORD="$(openssl rand -hex 24)"
printf 'username,password,groups\nadmin,%s,admin\n' "$DEMO_ADMIN_PASSWORD" > "$DEMO_USERS_CSV"
docker compose -f demo/docker-compose.yml up -d --build
./demo/try.sh
```

A deliberately leaky MCP server returns a config file with a (fake) AWS key and a test card number. Your agent gets:

```
AWS_ACCESS_KEY_ID=[REDACTED:aws-access-key]
BILLING_TEST_CARD=[REDACTED:credit-card]
```

Details in [demo/README.md](demo/README.md).

## Use it with your own MCP servers

```bash
cp config.example.json config.json   # point "nodes" at your MCP servers
```

Add an agent and give it access to one of your nodes in `config.json`:

```json
{
  "seed_agents": [
    { "client_id": "demo-agent", "client_secret": "change-me", "name": "local demo", "groups": ["demo"] }
  ],
  "policies": [
    { "group": "demo", "node": "<node-name>", "rule_type": "allow" }
  ]
}
```

```bash
docker compose up --build

# get a token for that node
curl -s http://localhost:8080/token \
  -d grant_type=client_credentials -d client_id=demo-agent -d client_secret=change-me -d resource=<node-name>
```

Then point your MCP client at `http://localhost:8080/mcp/<node-name>` with `Authorization: Bearer <access_token>`.

`policies` from `config.json` apply at startup until an admin changes the rule set. After that, the SQLite
database is authoritative across restarts, even if the admin cleared all rules. Make further changes through
the admin API or UI.

No Docker? `make run` builds the admin UI and runs the gateway with your local Go toolchain (Go and Node.js needed).

## Run a read-only security probe

`spidercob probe` checks HTTP(S) hosts and web APIs you own or are authorized to test.
It writes a redacted JSON report to stdout, or to a file with `--out PATH`.

```bash
go install github.com/SpiderCob/spidercob-gateway/cmd/spidercob@latest
spidercob probe --help
spidercob probe --target https://api.example.com --type host --fail-on high
```

- `--target URL` is required. `--type` selects `host` (the default), `web_api`,
  `mcp_server`, or `rag_endpoint`.
- For `web_api`, repeat `--route /path` to declare protected routes. Without these,
  the unauthenticated-access and method-override checks are skipped.
- To opt in to cross-account reads, declare each object route with
  `--object-route /path` and supply two test-account bearer tokens via
  `SPIDERCOB_PROBE_TOKEN` and `SPIDERCOB_PROBE_TOKEN_B`. The cross-account check is
  skipped without both tokens and an object route; it never uses `--route` as a fallback.
- `--env prod` (default) caps `--rate-limit` at 2 requests/second; staging
  caps it at 10. `--timeout`, `--max-duration` and `--max-body-bytes` bound the run.
  `--local` permits loopback for local testing; private IPs are blocked by default.
  See `spidercob probe --help` for all flags and defaults.
- `--fail-on` sets the minimum severity for a failing check to affect the exit code:
  `info`, `low`, `medium`, `high` (default), `critical`, or `none`.
  `none` disables only findings-based exits, not aborted runs or other run errors.

| Exit code | Meaning |
| --- | --- |
| 0 | Run completed and no failing check met the threshold. |
| 1 | At least one check failed at or above the threshold. |
| 2 | Invalid input or fatal local error (for example, writing the report failed). |
| 3 | Target unreachable. |
| 4 | TLS verification or handshake failed. |
| 5 | Run aborted due to rate limiting (`aborted_rate_limited`), regardless of `--fail-on`. |

The JSON report is still written for exits 1, 3, 4 and 5. Check its top-level
`status` to distinguish a completed run from a rate-limited partial report
(`aborted_rate_limited`) or a failed run (`failed`).

## Use it with Claude Code, Claude Desktop or Cursor

Interactive clients shouldn't have to juggle expiring tokens. `spidercob connect` runs a small local sidecar that
holds the agent's credential and refreshes tokens in the background:

```bash
export SPIDERCOB_CLIENT_SECRET=change-me
spidercob connect -gateway http://localhost:8080 -client-id demo-agent -node <node-name>
```

Point your client at the local URL it prints instead of the MCP server.

## Install

Signed binaries for Linux and macOS (amd64/arm64) are on the
[Releases page](https://github.com/SpiderCob/spidercob-gateway/releases), signed with Sigstore/cosign
([how to verify](docs/verify-release.md)). Container images (`ghcr.io/spidercob/spidercob-gateway`) start with the
next release.

Homebrew is not available yet: no formula has been published to
[SpiderCob/homebrew-tap](https://github.com/SpiderCob/homebrew-tap). Until one is, download the tarball for your
platform from the [latest release](https://github.com/SpiderCob/spidercob-gateway/releases/latest).

## Status

Pre-alpha: it works end to end and is tested (unit tests plus real end-to-end runs against the compiled binary), but
it isn't production-ready yet. Streamed (SSE) responses get the same scanning as normal ones: secrets, card numbers and
SSNs are redacted, and email/phone (when enabled), entropy and injection hits are flagged. One limit: a single match
longer than about 512 bytes that is split across chunks could be missed.

Also included: external IdP support (ID-JAG / MCP Enterprise-Managed Authorization, tested against Keycloak), CSV user
import for teams without an identity provider, Prometheus metrics and health probes, and `spidercob-admin`, which lets
you manage the gateway from an MCP client.

## Learn more

- [Detailed feature notes and roadmap](docs/ROADMAP.md)
- [Design](docs/design.md) · [Spec conformance](docs/spec/conformance.md) · [Observability](docs/observability.md)

## Contributing

Issues and pull requests are welcome. Good first contributions: new scanner rules. Please report security issues
privately as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. Part of [Spidercob](https://spidercob.com), open-source guardrails for AI agents.
