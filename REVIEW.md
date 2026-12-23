# Code Review Guide — spidercob-gateway

Use this checklist to review PRs, especially bot-authored ones, before merge.

## 1. Correctness and Scope
- Verify the change solves the stated problem without unrelated edits, dead code, or debug artifacts.
- Check edge cases, error handling, nil/None handling, timeouts, and concurrency safety.
- Confirm backwards compatibility for public APIs, CLI flags, config schemas, and GitHub Action inputs/outputs.

## 2. Security and Secrets (SpiderCob Standard)
- No hardcoded secrets, tokens, API keys, credentials, or real PII in code, tests, or fixtures.
- Validate untrusted inputs, file paths, shell arguments, and regexes (check for ReDoS on pattern scanners).
- Review new or updated dependencies for necessity, version pinning, and known vulnerabilities.
- Check permissions, least privilege (especially GitHub Actions `permissions:`), and safe defaults.

## 3. Tests and Verification
- New behavior and bug fixes have targeted unit/integration tests covering both happy paths and failure cases.
- Existing test suites, linters, type checks, and builds pass without skipped or weakened assertions.
- Check for false-positive or false-negative regressions on DLP/CVE/security scanning rules.

## 4. Maintainability and Documentation
- Keep functions small, clear, and consistent with repo conventions.
- Update README, setup docs, config examples, or changelogs when user-facing behavior changes.

## 5. Repo-Specific Checks

### Verification commands
- From the repo root, `make build` builds and embeds the dashboard before compiling the gateway. `make test` checks `gofmt -l .`, `go vet ./...`, and `go build ./...`, then runs `go test ./... -race -count=1`.
- Run `make ci` before opening a PR as required by [CLAUDE.md](CLAUDE.md). It builds the dashboard and runs the Go suite and real end-to-end checks; it requires GoReleaser. Keep MCP traffic tests against a real MCP server in an isolated environment.
- In `web/`, run `npm ci`, `npm run build` (TypeScript and Vite), and `npm run lint` (Oxlint). For browser coverage, run `npx playwright install chromium` and `npm run test:e2e`; see [web/README.md](web/README.md).
- For Keycloak ID-JAG interoperability, run `make ci-interop`; for production image changes, run `make ci-docker`. Both require Docker and are separate from `make ci`.

### Gateway behavior
- **Proxy and policy (`internal/proxy`, `internal/policy`):** Preserve JSON-RPC request and response semantics, bind MCP sessions to the authenticated principal and node, and enforce consistent `tools/list` filtering and `tools/call` authorization, including deny precedence and rate limits.
- **OAuth and admin (`internal/authserver`, `internal/idptrust`, `internal/adminapi`):** Verify JWT signature, issuer, audience, expiry, and revocation checks; preserve the separation between admin and node tokens. Check ID-JAG trust validation and ensure the dual-trust service gate still requires both an admin-scoped NHI token and a valid Spider-Snoop session with a platform-admin role. Review browser and standalone admin auth separately.
- **Storage and audit (`internal/store`, `internal/audit`):** Exercise SQLite migrations on fresh and existing databases. Preserve transactional audit appends and hash-chain verification, and keep credentials and unredacted sensitive payloads out of audit records.
- **Scanning and streaming (`internal/scan`, `internal/proxy`):** Check request and response DLP verdicts, including `block_on_scan_flag`. For streamable HTTP/SSE, verify redaction across chunk boundaries, valid framing and incremental delivery, response limits, and that blocking stops further output.
- **Tool pins and config (`internal/pin`, `internal/config`):** Preserve trust on first use, quarantine on tool definition drift, explicit approval of the live definition before re-pinning, and argument validation against pinned schemas. Check startup and reload validation and update `config.example.json` when settings change.
