package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenHandlesPathsWithURIMetacharacters(t *testing.T) {
	// '?' and '#' are meaningful in SQLite's "file:" URI DSN syntax --
	// unescaped, they truncate the path (everything after becomes a bogus
	// query string / fragment) instead of naming the actual file, and can
	// let a crafted path inject extra pragmas/query params.
	dir := t.TempDir()
	path := filepath.Join(dir, "weird?name#1.db")

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected sqlite to create the file at the exact requested path %q, got: %v", path, err)
	}
}

func TestOpenAppliesMigrationsAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")

	s1, err := Open(path)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if err := s1.Ping(); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopening the same file must not error re-applying migrations.
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer s2.Close()
	if err := s2.Ping(); err != nil {
		t.Fatalf("Ping after reopen: %v", err)
	}
}

func TestUserCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	u, err := s.CreateUser(ctx, "alice", "hash-1")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.ID == 0 || u.Username != "alice" || u.PasswordHash != "hash-1" {
		t.Fatalf("unexpected user: %+v", u)
	}
	if u.CreatedAt.IsZero() {
		t.Fatalf("expected CreatedAt to be set")
	}

	byName, err := s.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if byName != u {
		t.Fatalf("GetUserByUsername returned %+v, want %+v", byName, u)
	}

	byID, err := s.GetUserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if byID != u {
		t.Fatalf("GetUserByID returned %+v, want %+v", byID, u)
	}

	if _, err := s.GetUserByUsername(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserByUsername(nobody) = %v, want ErrNotFound", err)
	}

	if _, err := s.CreateUser(ctx, "alice", "hash-2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate CreateUser = %v, want ErrConflict", err)
	}
}

func TestAgentCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	a, err := s.CreateAgent(ctx, "client-123", "sechash-1", "ci-bot")
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if a.ID == 0 || a.ClientID != "client-123" || a.Name != "ci-bot" {
		t.Fatalf("unexpected agent: %+v", a)
	}

	byClient, err := s.GetAgentByClientID(ctx, "client-123")
	if err != nil {
		t.Fatalf("GetAgentByClientID: %v", err)
	}
	if byClient != a {
		t.Fatalf("GetAgentByClientID returned %+v, want %+v", byClient, a)
	}

	byID, err := s.GetAgentByID(ctx, a.ID)
	if err != nil {
		t.Fatalf("GetAgentByID: %v", err)
	}
	if byID != a {
		t.Fatalf("GetAgentByID returned %+v, want %+v", byID, a)
	}

	if _, err := s.GetAgentByClientID(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAgentByClientID(nope) = %v, want ErrNotFound", err)
	}

	if _, err := s.CreateAgent(ctx, "client-123", "sechash-2", "dup"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate CreateAgent = %v, want ErrConflict", err)
	}
}

func TestListAgents(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateAgent(ctx, "client-a", "hash-a", "agent-a"); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if _, err := s.CreateAgent(ctx, "client-b", "hash-b", "agent-b"); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}

	agents, err := s.ListAgents(ctx)
	if err != nil {
		t.Fatalf("ListAgents: %v", err)
	}
	if len(agents) != 2 {
		t.Fatalf("ListAgents = %+v, want 2 agents", agents)
	}

	// ListAgents backs the admin API's GET /admin/agents, which never
	// returns or uses secret_hash -- don't pull credential material into
	// memory (and this response's blast radius) that no caller needs.
	for _, a := range agents {
		if a.SecretHash != "" {
			t.Fatalf("ListAgents must not populate SecretHash, got %q for %s", a.SecretHash, a.ClientID)
		}
	}
}

func TestRevokeAgent(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	a, err := s.CreateAgent(ctx, "client-r", "hash", "revoke-me")
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if a.RevokedAt != nil {
		t.Fatalf("newly created agent has RevokedAt = %v, want nil", a.RevokedAt)
	}

	if err := s.RevokeAgent(ctx, "client-r"); err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}
	revoked, err := s.GetAgentByClientID(ctx, "client-r")
	if err != nil {
		t.Fatalf("GetAgentByClientID: %v", err)
	}
	if revoked.RevokedAt == nil {
		t.Fatalf("expected RevokedAt to be set after RevokeAgent")
	}

	// Idempotent: revoking again is not an error.
	if err := s.RevokeAgent(ctx, "client-r"); err != nil {
		t.Fatalf("RevokeAgent (again): %v", err)
	}

	if err := s.RevokeAgent(ctx, "never-existed"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokeAgent (unknown client_id) = %v, want ErrNotFound", err)
	}
}

func TestExternalIdentityResolveOrCreate(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.GetUserByExternalIdentity(ctx, "https://idp.example.com", "alice-sub"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserByExternalIdentity (unprovisioned) = %v, want ErrNotFound", err)
	}

	u, created, err := s.ResolveOrCreateExternalUser(ctx, "https://idp.example.com", "alice-sub", "ext_alice", "!unusable")
	if err != nil {
		t.Fatalf("ResolveOrCreateExternalUser (first login): %v", err)
	}
	if !created {
		t.Fatalf("expected created=true on first login")
	}

	got, err := s.GetUserByExternalIdentity(ctx, "https://idp.example.com", "alice-sub")
	if err != nil {
		t.Fatalf("GetUserByExternalIdentity: %v", err)
	}
	if got != u {
		t.Fatalf("GetUserByExternalIdentity = %+v, want %+v", got, u)
	}

	// Second login for the same (issuer, subject) resolves the same user,
	// doesn't create a duplicate.
	u2, created2, err := s.ResolveOrCreateExternalUser(ctx, "https://idp.example.com", "alice-sub", "ext_alice_2", "!unusable")
	if err != nil {
		t.Fatalf("ResolveOrCreateExternalUser (second login): %v", err)
	}
	if created2 {
		t.Fatalf("expected created=false on second login")
	}
	if u2 != u {
		t.Fatalf("second login resolved a different user: %+v, want %+v", u2, u)
	}

	// A different subject at the same issuer must not resolve to the same user.
	if _, err := s.GetUserByExternalIdentity(ctx, "https://idp.example.com", "bob-sub"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUserByExternalIdentity (different subject) = %v, want ErrNotFound", err)
	}

	// The same (issuer, subject) pair can't be linked to two different users.
	u3, err := s.CreateUser(ctx, "ext_manual", "!unusable")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := s.LinkExternalIdentity(ctx, u3.ID, "https://idp.example.com", "alice-sub"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate LinkExternalIdentity = %v, want ErrConflict", err)
	}
}

func TestExternalIdentityResolveOrCreate_ConcurrentFirstLoginNoDuplicate(t *testing.T) {
	// The race this guards against: two concurrent first-logins for the
	// same (issuer, subject) must resolve to exactly one user, not two.
	s := openTestStore(t)
	ctx := context.Background()

	const n = 10
	type result struct {
		u   User
		err error
	}
	results := make(chan result, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			u, _, err := s.ResolveOrCreateExternalUser(ctx, "https://idp.example.com", "concurrent-sub",
				fmt.Sprintf("ext_concurrent_%d", i), "!unusable")
			results <- result{u, err}
		}(i)
	}

	seen := map[int64]bool{}
	for i := 0; i < n; i++ {
		r := <-results
		if r.err != nil {
			t.Fatalf("ResolveOrCreateExternalUser: %v", r.err)
		}
		seen[r.u.ID] = true
	}
	if len(seen) != 1 {
		t.Fatalf("expected exactly one distinct user across %d concurrent first-logins, got %d", n, len(seen))
	}
}

func intPtr(i int) *int       { return &i }
func strPtr(s string) *string { return &s }

func TestToolPin_CreateGetQuarantine(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.GetToolPin(ctx, "jira", "search_issues"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetToolPin (unpinned) = %v, want ErrNotFound", err)
	}

	pin, err := s.CreateToolPin(ctx, "jira", "search_issues", "hash-v1", "")
	if err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if pin.Node != "jira" || pin.ToolName != "search_issues" || pin.Hash != "hash-v1" {
		t.Fatalf("unexpected pin: %+v", pin)
	}
	if pin.QuarantinedAt != nil {
		t.Fatalf("expected a freshly-established pin to not be quarantined, got %+v", pin.QuarantinedAt)
	}
	if pin.InputSchema != nil {
		t.Fatalf("expected InputSchema to be nil for an empty-string input, got %v", *pin.InputSchema)
	}
	if pin.PinnedAt.IsZero() {
		t.Fatalf("expected PinnedAt to be set")
	}

	got, err := s.GetToolPin(ctx, "jira", "search_issues")
	if err != nil {
		t.Fatalf("GetToolPin: %v", err)
	}
	if got != pin {
		t.Fatalf("GetToolPin = %+v, want %+v", got, pin)
	}

	if _, err := s.CreateToolPin(ctx, "jira", "search_issues", "hash-v2", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate CreateToolPin = %v, want ErrConflict", err)
	}

	if err := s.QuarantineToolPin(ctx, "jira", "search_issues", "hash changed from hash-v1 to hash-v2"); err != nil {
		t.Fatalf("QuarantineToolPin: %v", err)
	}
	quarantined, err := s.GetToolPin(ctx, "jira", "search_issues")
	if err != nil {
		t.Fatalf("GetToolPin (after quarantine): %v", err)
	}
	if quarantined.QuarantinedAt == nil {
		t.Fatalf("expected QuarantinedAt to be set")
	}
	if quarantined.DriftDetail == nil || *quarantined.DriftDetail != "hash changed from hash-v1 to hash-v2" {
		t.Fatalf("DriftDetail = %v, want the drift detail string", quarantined.DriftDetail)
	}

	// Idempotent: quarantining an already-quarantined pin again just
	// updates the detail, it doesn't error.
	if err := s.QuarantineToolPin(ctx, "jira", "search_issues", "second drift"); err != nil {
		t.Fatalf("QuarantineToolPin (again): %v", err)
	}

	if err := s.QuarantineToolPin(ctx, "jira", "never-pinned-tool", "n/a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("QuarantineToolPin (never pinned) = %v, want ErrNotFound", err)
	}
}

func TestToolPin_InputSchemaPersists(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	schema := `{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`
	pin, err := s.CreateToolPin(ctx, "jira", "get_ticket", "hash-v1", schema)
	if err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if pin.InputSchema == nil || *pin.InputSchema != schema {
		t.Fatalf("pin.InputSchema = %v, want %q", pin.InputSchema, schema)
	}

	got, err := s.GetToolPin(ctx, "jira", "get_ticket")
	if err != nil {
		t.Fatalf("GetToolPin: %v", err)
	}
	if got.InputSchema == nil || *got.InputSchema != schema {
		t.Fatalf("GetToolPin's InputSchema = %v, want %q", got.InputSchema, schema)
	}
}

func TestToolPinsForNode(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateToolPin(ctx, "jira", "search_issues", "h1", ""); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if _, err := s.CreateToolPin(ctx, "jira", "create_issue", "h2", ""); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if _, err := s.CreateToolPin(ctx, "postgres-ro", "query", "h3", ""); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}

	pins, err := s.ToolPinsForNode(ctx, "jira")
	if err != nil {
		t.Fatalf("ToolPinsForNode: %v", err)
	}
	if len(pins) != 2 {
		t.Fatalf("ToolPinsForNode(jira) = %+v, want 2 pins", pins)
	}

	empty, err := s.ToolPinsForNode(ctx, "unknown-node")
	if err != nil {
		t.Fatalf("ToolPinsForNode (unknown node): %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("ToolPinsForNode(unknown-node) = %+v, want none", empty)
	}
}

func TestListQuarantinedToolPins(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateToolPin(ctx, "jira", "search_issues", "h1", ""); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if _, err := s.CreateToolPin(ctx, "jira", "create_issue", "h2", ""); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if _, err := s.CreateToolPin(ctx, "postgres-ro", "query", "h3", ""); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}

	// Nothing quarantined yet.
	none, err := s.ListQuarantinedToolPins(ctx)
	if err != nil {
		t.Fatalf("ListQuarantinedToolPins: %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("ListQuarantinedToolPins (before any quarantine) = %+v, want none", none)
	}

	if err := s.QuarantineToolPin(ctx, "jira", "search_issues", "drift 1"); err != nil {
		t.Fatalf("QuarantineToolPin: %v", err)
	}
	if err := s.QuarantineToolPin(ctx, "postgres-ro", "query", "drift 2"); err != nil {
		t.Fatalf("QuarantineToolPin: %v", err)
	}

	quarantined, err := s.ListQuarantinedToolPins(ctx)
	if err != nil {
		t.Fatalf("ListQuarantinedToolPins: %v", err)
	}
	if len(quarantined) != 2 {
		t.Fatalf("ListQuarantinedToolPins = %+v, want 2 (across both nodes)", quarantined)
	}
	var sawJira, sawPostgres bool
	for _, p := range quarantined {
		if p.Node == "jira" && p.ToolName == "search_issues" {
			sawJira = true
		}
		if p.Node == "postgres-ro" && p.ToolName == "query" {
			sawPostgres = true
		}
		if p.QuarantinedAt == nil {
			t.Fatalf("expected QuarantinedAt set on every listed row: %+v", p)
		}
	}
	if !sawJira || !sawPostgres {
		t.Fatalf("expected both quarantined pins listed, got %+v", quarantined)
	}
	// The never-quarantined jira/create_issue pin must not appear.
	for _, p := range quarantined {
		if p.Node == "jira" && p.ToolName == "create_issue" {
			t.Fatalf("a never-quarantined pin appeared in the quarantined list: %+v", p)
		}
	}
}

func TestApproveToolPin(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateToolPin(ctx, "jira", "search_issues", "hash-v1", `{"type":"object"}`); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if _, err := s.CreateToolPin(ctx, "jira", "create_issue", "other-hash", ""); err != nil {
		t.Fatalf("CreateToolPin: %v", err)
	}
	if err := s.QuarantineToolPin(ctx, "jira", "search_issues", "hash changed"); err != nil {
		t.Fatalf("QuarantineToolPin: %v", err)
	}

	if err := s.ApproveToolPin(ctx, "jira", "search_issues", "hash-v2", `{"type":"object","properties":{"q":{}}}`); err != nil {
		t.Fatalf("ApproveToolPin: %v", err)
	}

	got, err := s.GetToolPin(ctx, "jira", "search_issues")
	if err != nil {
		t.Fatalf("GetToolPin: %v", err)
	}
	if got.QuarantinedAt != nil {
		t.Fatalf("expected QuarantinedAt cleared after approval, got %v", got.QuarantinedAt)
	}
	if got.DriftDetail != nil {
		t.Fatalf("expected DriftDetail cleared after approval, got %v", *got.DriftDetail)
	}
	if got.Hash != "hash-v2" {
		t.Fatalf("Hash = %q, want hash-v2", got.Hash)
	}
	if got.InputSchema == nil || *got.InputSchema != `{"type":"object","properties":{"q":{}}}` {
		t.Fatalf("InputSchema = %v, want the new schema", got.InputSchema)
	}

	// A second, unrelated pin on the same node is unaffected.
	other, err := s.GetToolPin(ctx, "jira", "create_issue")
	if err != nil {
		t.Fatalf("GetToolPin (other): %v", err)
	}
	if other.Hash != "other-hash" {
		t.Fatalf("unrelated pin's hash changed: got %q, want other-hash", other.Hash)
	}

	if err := s.ApproveToolPin(ctx, "jira", "never-pinned-tool", "h", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ApproveToolPin (never pinned) = %v, want ErrNotFound", err)
	}
}

func TestReplacePoliciesAndPoliciesForGroups(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	eng, err := s.CreateGroup(ctx, "engineering")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	sre, err := s.CreateGroup(ctx, "sre")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	got, err := s.PoliciesForGroups(ctx, []int64{eng.ID}, "jira")
	if err != nil {
		t.Fatalf("PoliciesForGroups (empty): %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no policies before ReplacePolicies, got %+v", got)
	}

	err = s.ReplacePolicies(ctx, []NewPolicy{
		{GroupID: eng.ID, Node: "jira", RuleType: PolicyAllow, Methods: []string{"tools/call"}, Tools: []string{"search_issues"}},
		{GroupID: eng.ID, Node: "jira", RuleType: PolicyDeny, Methods: []string{"tools/call"}, Tools: []string{"delete_issue"}},
		{GroupID: sre.ID, Node: "jira", RuleType: PolicyAllow, RateLimitMaxCalls: intPtr(10), RateLimitWindowSeconds: intPtr(60), BlockOnScanFlag: true},
		{GroupID: sre.ID, Node: "postgres-ro", RuleType: PolicyAllow},
	})
	if err != nil {
		t.Fatalf("ReplacePolicies: %v", err)
	}

	engPolicies, err := s.PoliciesForGroups(ctx, []int64{eng.ID}, "jira")
	if err != nil {
		t.Fatalf("PoliciesForGroups (eng): %v", err)
	}
	if len(engPolicies) != 2 {
		t.Fatalf("expected 2 policies for eng/jira, got %+v", engPolicies)
	}

	srePolicies, err := s.PoliciesForGroups(ctx, []int64{sre.ID}, "jira")
	if err != nil {
		t.Fatalf("PoliciesForGroups (sre): %v", err)
	}
	if len(srePolicies) != 1 {
		t.Fatalf("expected 1 policy for sre/jira, got %+v", srePolicies)
	}
	p := srePolicies[0]
	if p.RuleType != PolicyAllow || !p.BlockOnScanFlag {
		t.Fatalf("unexpected policy: %+v", p)
	}
	if p.RateLimitMaxCalls == nil || *p.RateLimitMaxCalls != 10 {
		t.Fatalf("RateLimitMaxCalls = %v, want 10", p.RateLimitMaxCalls)
	}
	if p.RateLimitWindowSeconds == nil || *p.RateLimitWindowSeconds != 60 {
		t.Fatalf("RateLimitWindowSeconds = %v, want 60", p.RateLimitWindowSeconds)
	}
	if len(p.Methods) != 0 {
		t.Fatalf("expected empty Methods (all methods), got %v", p.Methods)
	}

	// Wrong node must not leak in.
	noPostgres, err := s.PoliciesForGroups(ctx, []int64{eng.ID}, "postgres-ro")
	if err != nil {
		t.Fatalf("PoliciesForGroups (wrong node): %v", err)
	}
	if len(noPostgres) != 0 {
		t.Fatalf("expected no eng policies for postgres-ro, got %+v", noPostgres)
	}

	// A second ReplacePolicies call fully replaces, not accumulates.
	if err := s.ReplacePolicies(ctx, []NewPolicy{
		{GroupID: eng.ID, Node: "jira", RuleType: PolicyAllow},
	}); err != nil {
		t.Fatalf("ReplacePolicies (second call): %v", err)
	}
	afterReplace, err := s.PoliciesForGroups(ctx, []int64{eng.ID}, "jira")
	if err != nil {
		t.Fatalf("PoliciesForGroups (after replace): %v", err)
	}
	if len(afterReplace) != 1 {
		t.Fatalf("expected exactly 1 policy after replacement, got %+v (replace should not accumulate)", afterReplace)
	}
	sreAfterReplace, err := s.PoliciesForGroups(ctx, []int64{sre.ID}, "jira")
	if err != nil {
		t.Fatalf("PoliciesForGroups (sre after replace): %v", err)
	}
	if len(sreAfterReplace) != 0 {
		t.Fatalf("expected sre's policies gone after full replace, got %+v", sreAfterReplace)
	}
}

func TestFailedPolicyReplacementDoesNotTakeOwnership(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	group, err := s.CreateGroup(ctx, "engineering")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	configured := []NewPolicy{{GroupID: group.ID, Node: "echo", RuleType: PolicyDeny}}
	if applied, err := s.ReplaceConfigPolicies(ctx, configured); err != nil || !applied {
		t.Fatalf("ReplaceConfigPolicies: applied=%v, err=%v", applied, err)
	}

	invalid := []NewPolicy{
		{GroupID: group.ID, Node: "echo", RuleType: PolicyAllow},
		{GroupID: group.ID, Node: "echo", RuleType: "invalid"},
	}
	if err := s.ReplacePolicies(ctx, invalid); err == nil {
		t.Fatal("ReplacePolicies unexpectedly accepted invalid rule")
	}
	if managed, err := s.PoliciesManagedByAdmin(ctx); err != nil || managed {
		t.Fatalf("PoliciesManagedByAdmin after failed replace: managed=%v, err=%v", managed, err)
	}
	if got, err := s.AllPolicies(ctx); err != nil || len(got) != 1 || got[0].RuleType != PolicyDeny {
		t.Fatalf("AllPolicies after failed replace: got %+v, err=%v; want the original deny rule", got, err)
	}

	if err := s.ReplacePolicies(ctx, nil); err != nil {
		t.Fatalf("clear policies: %v", err)
	}
	if applied, err := s.ReplaceConfigPolicies(ctx, configured); err != nil || applied {
		t.Fatalf("ReplaceConfigPolicies after admin clear: applied=%v, err=%v", applied, err)
	}
	if got, err := s.AllPolicies(ctx); err != nil || len(got) != 0 {
		t.Fatalf("AllPolicies after admin clear: got %+v, err=%v; want no rules", got, err)
	}
}

func TestAllPolicies(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	empty, err := s.AllPolicies(ctx)
	if err != nil {
		t.Fatalf("AllPolicies (empty): %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected no policies yet, got %+v", empty)
	}

	eng, err := s.CreateGroup(ctx, "engineering")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	sre, err := s.CreateGroup(ctx, "sre")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := s.ReplacePolicies(ctx, []NewPolicy{
		{GroupID: eng.ID, Node: "jira", RuleType: PolicyAllow},
		{GroupID: sre.ID, Node: "postgres-ro", RuleType: PolicyDeny},
	}); err != nil {
		t.Fatalf("ReplacePolicies: %v", err)
	}

	all, err := s.AllPolicies(ctx)
	if err != nil {
		t.Fatalf("AllPolicies: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("AllPolicies = %+v, want 2 policies (unfiltered, across every group)", all)
	}
}

func TestGetGroupByName(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.GetGroupByName(ctx, "engineering"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetGroupByName (unprovisioned) = %v, want ErrNotFound", err)
	}

	created, err := s.CreateGroup(ctx, "engineering")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	got, err := s.GetGroupByName(ctx, "engineering")
	if err != nil {
		t.Fatalf("GetGroupByName: %v", err)
	}
	if got != created {
		t.Fatalf("GetGroupByName = %+v, want %+v", got, created)
	}
}

func TestGroupMembership(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	u, err := s.CreateUser(ctx, "bob", "hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	a, err := s.CreateAgent(ctx, "client-9", "sechash", "job")
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	g, err := s.CreateGroup(ctx, "engineering")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if g.ID == 0 || g.Name != "engineering" {
		t.Fatalf("unexpected group: %+v", g)
	}

	if err := s.AssignUserGroup(ctx, u.ID, g.ID); err != nil {
		t.Fatalf("AssignUserGroup: %v", err)
	}
	// Assigning twice must be idempotent, not an error.
	if err := s.AssignUserGroup(ctx, u.ID, g.ID); err != nil {
		t.Fatalf("AssignUserGroup (repeat): %v", err)
	}
	if err := s.AssignAgentGroup(ctx, a.ID, g.ID); err != nil {
		t.Fatalf("AssignAgentGroup: %v", err)
	}

	userGroups, err := s.UserGroups(ctx, u.ID)
	if err != nil {
		t.Fatalf("UserGroups: %v", err)
	}
	if len(userGroups) != 1 || userGroups[0].Name != "engineering" {
		t.Fatalf("UserGroups = %+v, want [engineering]", userGroups)
	}

	agentGroups, err := s.AgentGroups(ctx, a.ID)
	if err != nil {
		t.Fatalf("AgentGroups: %v", err)
	}
	if len(agentGroups) != 1 || agentGroups[0].Name != "engineering" {
		t.Fatalf("AgentGroups = %+v, want [engineering]", agentGroups)
	}

	if _, err := s.CreateGroup(ctx, "engineering"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate CreateGroup = %v, want ErrConflict", err)
	}
}

func TestListGroups(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateGroup(ctx, "engineering"); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if _, err := s.CreateGroup(ctx, "support"); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	groups, err := s.ListGroups(ctx)
	if err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	if len(groups) != 2 {
		t.Fatalf("ListGroups = %+v, want 2 groups", groups)
	}
}

func TestDeleteGroup(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateGroup(ctx, "throwaway"); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := s.DeleteGroup(ctx, "throwaway"); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	if _, err := s.GetGroupByName(ctx, "throwaway"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetGroupByName after delete = %v, want ErrNotFound", err)
	}

	if err := s.DeleteGroup(ctx, "never-existed"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteGroup (unknown name) = %v, want ErrNotFound", err)
	}

	// A group still referenced by a policy must not be silently
	// deletable, even though the schema's own FK is ON DELETE CASCADE --
	// deleting the group would otherwise silently wipe that policy row
	// too (story 27).
	g2, err := s.CreateGroup(ctx, "policy-holder")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := s.ReplacePolicies(ctx, []NewPolicy{
		{GroupID: g2.ID, Node: "jira", RuleType: PolicyAllow},
	}); err != nil {
		t.Fatalf("ReplacePolicies: %v", err)
	}
	if err := s.DeleteGroup(ctx, "policy-holder"); !errors.Is(err, ErrConflict) {
		t.Fatalf("DeleteGroup (still referenced by a policy) = %v, want ErrConflict", err)
	}
	if _, err := s.GetGroupByName(ctx, "policy-holder"); err != nil {
		t.Fatalf("group must still exist after a refused delete: %v", err)
	}
}

// TestDeleteGroup_ConcurrentPolicyInsertNeverSilentlyCascaded guards
// the TOCTOU race Copilot's review flagged on PR #14: as three separate
// statements, a policy could be inserted referencing a group between
// DeleteGroup's COUNT and its DELETE, and the DELETE would then
// silently cascade-wipe that just-created policy despite the check
// existing specifically to prevent that. Hammers both operations
// concurrently across many freshly-created groups (same style as this
// package's existing TestExternalIdentityResolveOrCreate_
// ConcurrentFirstLoginNoDuplicate) so real scheduling jitter has many
// chances to land the race window the old, non-transactional code
// left open.
func TestDeleteGroup_ConcurrentPolicyInsertNeverSilentlyCascaded(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	// All pairs are launched up front, not iteration-by-iteration --
	// with the store's single shared connection (MaxOpenConns(1)),
	// having many groups' work queued at once means many *other*
	// groups' statements can land in the gap between one group's COUNT
	// and its DELETE, which is what actually gives the old,
	// non-transactional code's race window a realistic chance of being
	// hit by scheduling alone, rather than relying on luck within an
	// otherwise-uncontended single pair.
	const n = 100
	groups := make([]Group, n)
	for i := 0; i < n; i++ {
		g, err := s.CreateGroup(ctx, fmt.Sprintf("race-group-%d", i))
		if err != nil {
			t.Fatalf("CreateGroup %d: %v", i, err)
		}
		groups[i] = g
	}

	insertErrs := make([]error, n)
	deleteErrs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(2 * n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			defer wg.Done()
			_, insertErrs[i] = s.db.ExecContext(ctx,
				`INSERT INTO policies (group_id, node, rule_type) VALUES (?, ?, ?)`, groups[i].ID, "jira", "allow")
		}()
		go func() {
			defer wg.Done()
			deleteErrs[i] = s.DeleteGroup(ctx, groups[i].Name)
		}()
	}
	wg.Wait()

	// If a raw policy insert reports success, that policy must still
	// actually exist -- a concurrent DeleteGroup must never have
	// cascaded it away out from under a caller who was just told their
	// insert succeeded. foreign_keys(1) is on, so an insert that
	// actually lands *after* the group is fully gone fails with a
	// constraint error (insertErr != nil in that ordering) rather than
	// silently referencing nothing.
	for i := 0; i < n; i++ {
		if insertErrs[i] != nil {
			continue
		}
		var count int
		if err := s.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM policies WHERE group_id = ?`, groups[i].ID,
		).Scan(&count); err != nil {
			t.Fatalf("group %d: count policies: %v", i, err)
		}
		if count == 0 {
			t.Fatalf("group %d: a policy insert reported success but was silently cascaded away by a concurrent DeleteGroup", i)
		}
		if deleteErrs[i] == nil {
			t.Fatalf("group %d: both the policy insert and DeleteGroup reported success -- DeleteGroup should have seen the reference and returned ErrConflict", i)
		}
	}
}

func TestRemoveGroupMembership(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	u, err := s.CreateUser(ctx, "carol", "hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	a, err := s.CreateAgent(ctx, "client-rm", "hash", "job")
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	g, err := s.CreateGroup(ctx, "temp-access")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	if err := s.AssignUserGroup(ctx, u.ID, g.ID); err != nil {
		t.Fatalf("AssignUserGroup: %v", err)
	}
	if err := s.AssignAgentGroup(ctx, a.ID, g.ID); err != nil {
		t.Fatalf("AssignAgentGroup: %v", err)
	}

	if err := s.RemoveUserGroup(ctx, u.ID, g.ID); err != nil {
		t.Fatalf("RemoveUserGroup: %v", err)
	}
	if err := s.RemoveAgentGroup(ctx, a.ID, g.ID); err != nil {
		t.Fatalf("RemoveAgentGroup: %v", err)
	}

	userGroups, err := s.UserGroups(ctx, u.ID)
	if err != nil {
		t.Fatalf("UserGroups: %v", err)
	}
	if len(userGroups) != 0 {
		t.Fatalf("UserGroups after removal = %+v, want none", userGroups)
	}
	agentGroups, err := s.AgentGroups(ctx, a.ID)
	if err != nil {
		t.Fatalf("AgentGroups: %v", err)
	}
	if len(agentGroups) != 0 {
		t.Fatalf("AgentGroups after removal = %+v, want none", agentGroups)
	}

	// Idempotent: removing a membership that doesn't exist is not an error.
	if err := s.RemoveUserGroup(ctx, u.ID, g.ID); err != nil {
		t.Fatalf("RemoveUserGroup (already removed): %v", err)
	}
	if err := s.RemoveAgentGroup(ctx, a.ID, g.ID); err != nil {
		t.Fatalf("RemoveAgentGroup (already removed): %v", err)
	}
}

func TestRevocationLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	revoked, err := s.IsRevoked(ctx, "jti-1")
	if err != nil {
		t.Fatalf("IsRevoked: %v", err)
	}
	if revoked {
		t.Fatalf("jti-1 should not be revoked before RevokeJTI")
	}

	future := time.Now().Add(time.Hour).Truncate(time.Second)
	if err := s.RevokeJTI(ctx, "jti-1", future); err != nil {
		t.Fatalf("RevokeJTI: %v", err)
	}

	revoked, err = s.IsRevoked(ctx, "jti-1")
	if err != nil {
		t.Fatalf("IsRevoked after revoke: %v", err)
	}
	if !revoked {
		t.Fatalf("jti-1 should be revoked")
	}

	// A revocation already expired in the past must not show up when
	// hydrating the in-memory denylist on startup.
	past := time.Now().Add(-time.Hour)
	if err := s.RevokeJTI(ctx, "jti-expired", past); err != nil {
		t.Fatalf("RevokeJTI (expired): %v", err)
	}

	revs, err := s.LoadRevocations(ctx)
	if err != nil {
		t.Fatalf("LoadRevocations: %v", err)
	}
	if len(revs) != 1 || revs[0].JTI != "jti-1" {
		t.Fatalf("LoadRevocations = %+v, want only jti-1", revs)
	}

	// IsRevoked must agree with LoadRevocations: an expired revocation row
	// is not a live revocation anymore, even though the row still exists.
	revoked, err = s.IsRevoked(ctx, "jti-expired")
	if err != nil {
		t.Fatalf("IsRevoked (expired): %v", err)
	}
	if revoked {
		t.Fatalf("jti-expired's revocation is in the past and must not report as revoked")
	}
}

func TestConcurrentWrites(t *testing.T) {
	// Exercises the write-concurrency fix directly: many goroutines
	// hitting the same SQLite file at once must not surface "database is
	// locked" errors.
	s := openTestStore(t)
	ctx := context.Background()

	const n = 20
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			_, err := s.CreateUser(ctx, "user-"+time.Now().Format("150405.000000000")+"-"+string(rune('a'+i%26)), "hash")
			errs <- err
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Errorf("concurrent CreateUser failed: %v", err)
		}
	}
}

func TestProxyCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	p, err := s.CreateProxy(ctx, "client-123", "sechash-1", "us-east-proxy")
	if err != nil {
		t.Fatalf("CreateProxy: %v", err)
	}
	if p.ID == 0 || p.ClientID != "client-123" || p.Name != "us-east-proxy" {
		t.Fatalf("unexpected proxy: %+v", p)
	}

	byClient, err := s.GetProxyByClientID(ctx, "client-123")
	if err != nil {
		t.Fatalf("GetProxyByClientID: %v", err)
	}
	if byClient != p {
		t.Fatalf("GetProxyByClientID returned %+v, want %+v", byClient, p)
	}

	byID, err := s.GetProxyByID(ctx, p.ID)
	if err != nil {
		t.Fatalf("GetProxyByID: %v", err)
	}
	if byID != p {
		t.Fatalf("GetProxyByID returned %+v, want %+v", byID, p)
	}

	if _, err := s.GetProxyByClientID(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetProxyByClientID(nope) = %v, want ErrNotFound", err)
	}

	if _, err := s.CreateProxy(ctx, "client-123", "sechash-2", "dup"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate CreateProxy = %v, want ErrConflict", err)
	}
}

func TestListProxies(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	if _, err := s.CreateProxy(ctx, "client-a", "hash-a", "proxy-a"); err != nil {
		t.Fatalf("CreateProxy: %v", err)
	}
	if _, err := s.CreateProxy(ctx, "client-b", "hash-b", "proxy-b"); err != nil {
		t.Fatalf("CreateProxy: %v", err)
	}

	proxies, err := s.ListProxies(ctx)
	if err != nil {
		t.Fatalf("ListProxies: %v", err)
	}
	if len(proxies) != 2 {
		t.Fatalf("ListProxies = %+v, want 2 proxies", proxies)
	}

	// Mirrors ListAgents: backs the admin API's GET /admin/proxies, which
	// never returns or uses secret_hash.
	for _, p := range proxies {
		if p.SecretHash != "" {
			t.Fatalf("ListProxies must not populate SecretHash, got %q for %s", p.SecretHash, p.ClientID)
		}
	}
}

func TestRevokeProxy(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	p, err := s.CreateProxy(ctx, "client-r", "hash", "revoke-me")
	if err != nil {
		t.Fatalf("CreateProxy: %v", err)
	}
	if p.RevokedAt != nil {
		t.Fatalf("newly created proxy has RevokedAt = %v, want nil", p.RevokedAt)
	}

	if err := s.RevokeProxy(ctx, "client-r"); err != nil {
		t.Fatalf("RevokeProxy: %v", err)
	}
	revoked, err := s.GetProxyByClientID(ctx, "client-r")
	if err != nil {
		t.Fatalf("GetProxyByClientID: %v", err)
	}
	if revoked.RevokedAt == nil {
		t.Fatalf("expected RevokedAt to be set after RevokeProxy")
	}

	// Idempotent: revoking again is not an error.
	if err := s.RevokeProxy(ctx, "client-r"); err != nil {
		t.Fatalf("RevokeProxy (again): %v", err)
	}

	if err := s.RevokeProxy(ctx, "never-existed"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokeProxy (unknown client_id) = %v, want ErrNotFound", err)
	}
}
