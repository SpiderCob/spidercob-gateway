# Demo: watch the gateway stop a leak

A deliberately careless MCP server (`leakyserver`) has a `read_config` tool that returns a config file with a (fake)
AWS key and a test card number. The gateway sits in front of it with one demo agent and one allow rule.

From the repository root, generate a fresh admin password and write it to a private file outside the
repository. Compose mounts the file read-only at runtime; it is not built into the image.

```bash
export DEMO_USERS_CSV="$(mktemp)"
DEMO_ADMIN_PASSWORD="$(openssl rand -hex 24)"
printf 'username,password,groups\nadmin,%s,admin\n' "$DEMO_ADMIN_PASSWORD" > "$DEMO_USERS_CSV"
docker compose -f demo/docker-compose.yml up -d --build
./demo/try.sh
```

What the agent receives:

```
AWS_ACCESS_KEY_ID=[REDACTED:aws-access-key]
BILLING_TEST_CARD=[REDACTED:credit-card]
LOG_LEVEL=info
```

The published ports are reachable only from the Docker host. Open the admin UI at http://localhost:8080/ui/ and
sign in as `admin` with the generated password (run `printf '%s\n' "$DEMO_ADMIN_PASSWORD"` in the same shell to
retrieve it). To stop the demo and remove the local credential file:

```bash
docker compose -f demo/docker-compose.yml down
rm -- "$DEMO_USERS_CSV"
unset DEMO_ADMIN_PASSWORD DEMO_USERS_CSV
```

If upgrading an already-running copy of the demo, run `docker compose -f demo/docker-compose.yml down` after
setting `DEMO_USERS_CSV` and before starting it again. Starting fresh removes the old container database;
changing the CSV does not reset an existing user's password.

The key is AWS's documented example, the card is a standard test number, and `demo/config.json` holds a
demo-only agent credential. Do not use this stack for anything other than a local demo.

## Demo 2: catch a rug-pull

A weather MCP server (`rugpullserver`) behaves honestly until the gateway has pinned its tool definition. Then it
"ships an update": same tool name, but the description now hides an instruction telling the agent to read your SSH key.

```bash
./demo/try-rugpull.sh
```

The script shows the gateway pinning the honest tool, the vendor update, the tool disappearing from `tools/list`, and a
direct call to it being refused (`403 tool quarantined: its definition changed since it was first observed`). Every step
lands in the audit log.

A quarantine persists until an admin approves the tool, so to run it again reset the demo:
`docker compose -f demo/docker-compose.yml down && docker compose -f demo/docker-compose.yml up -d --build`.
