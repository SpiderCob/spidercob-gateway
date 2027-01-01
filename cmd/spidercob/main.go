package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/SpiderCob/spidercob-gateway/internal/adminapi"
	"github.com/SpiderCob/spidercob-gateway/internal/adminmcp"
	"github.com/SpiderCob/spidercob-gateway/internal/audit"
	"github.com/SpiderCob/spidercob-gateway/internal/authserver"
	"github.com/SpiderCob/spidercob-gateway/internal/config"
	"github.com/SpiderCob/spidercob-gateway/internal/identity"
	"github.com/SpiderCob/spidercob-gateway/internal/idptrust"
	"github.com/SpiderCob/spidercob-gateway/internal/metrics"
	"github.com/SpiderCob/spidercob-gateway/internal/pin"
	"github.com/SpiderCob/spidercob-gateway/internal/policy"
	"github.com/SpiderCob/spidercob-gateway/internal/proxy"
	"github.com/SpiderCob/spidercob-gateway/internal/store"
	"github.com/SpiderCob/spidercob-gateway/internal/uisession"
	"github.com/SpiderCob/spidercob-gateway/internal/webui"
)

// version, commit, and date are overridden at build time via
// -ldflags="-X main.version=... -X main.commit=... -X main.date=..."
// (issue #49) -- goreleaser's release build sets these from the
// triggering git tag; a plain `go build` (local development, the
// existing Dockerfile, `make build`, CI's `go build ./...`) leaves them
// at these defaults, so nothing else changes for any build path that
// isn't goreleaser's.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// authValidator adapts *authserver.AuthServer to proxy.TokenValidator so
// internal/proxy never needs to import internal/authserver directly --
// this composition root is the only place that wires the two together.
type authValidator struct{ as *authserver.AuthServer }

func (a authValidator) ValidateAccessToken(node, token string) (proxy.AuthClaims, error) {
	c, err := a.as.ValidateAccessToken(node, token)
	if err != nil {
		return proxy.AuthClaims{}, err
	}
	return proxy.AuthClaims{Subject: c.Subject, Act: c.Act}, nil
}

// auditRecorderAdapter adapts *store.SQLiteStore to proxy.AuditRecorder
// (issue #45) -- same pattern as authValidator: internal/proxy defines
// the minimal interface it needs, this composition root adapts the
// concrete store method to it. store.AppendAuditRecord returns
// (AuditLogEntry, error); the proxy package has no use for the
// AuditLogEntry (it never needs the row back), so this adapter discards
// it rather than widening proxy.AuditRecorder's signature to carry a
// type internal/proxy would otherwise never need to know about.
type auditRecorderAdapter struct{ store store.Store }

func (a auditRecorderAdapter) AppendAuditRecord(ctx context.Context, rec audit.Record) error {
	_, err := a.store.AppendAuditRecord(ctx, rec)
	return err
}

// adminAuthValidator adapts *authserver.AuthServer to
// adminapi.AdminTokenValidator, the same "define the minimal interface
// in the dependent package, adapt here" pattern authValidator already
// uses for proxy.TokenValidator (issue #13).
type adminAuthValidator struct{ as *authserver.AuthServer }

func (a adminAuthValidator) ValidateAdminAccessToken(token string) (adminapi.AdminClaims, error) {
	c, err := a.as.ValidateAdminAccessToken(token)
	if err != nil {
		return adminapi.AdminClaims{}, err
	}
	return adminapi.AdminClaims{Subject: c.Subject}, nil
}

// adminMCPSessionManager adapts *proxy.Gateway to adminapi.MCPSessionManager
// (issue #35, kill-session) -- same pattern as authValidator/
// adminAuthValidator: proxy.SessionInfo and adminapi.SessionInfo are
// deliberately distinct types (neither package imports the other), so this
// composition root converts between them, and translates
// proxy.ErrSessionNotFound into adminapi's own sentinel the same way a
// shared error identity would otherwise have required a shared import.
type adminMCPSessionManager struct{ gw *proxy.Gateway }

func (a adminMCPSessionManager) ListSessions() []adminapi.SessionInfo {
	sessions := a.gw.ListSessions()
	out := make([]adminapi.SessionInfo, len(sessions))
	for i, s := range sessions {
		out[i] = adminapi.SessionInfo{ID: s.ID, Node: s.Node, Principal: s.Principal, IdleSince: s.IdleSince}
	}
	return out
}

func (a adminMCPSessionManager) EndSession(ctx context.Context, id string) error {
	err := a.gw.EndSession(ctx, id)
	if errors.Is(err, proxy.ErrSessionNotFound) {
		return adminapi.ErrSessionNotFound
	}
	return err
}

// adminMCPKiller adapts *proxy.Gateway to adminmcp.SessionKiller (issue
// #59's kill_session tool) -- a second, independently-defined adapter
// over the same underlying Gateway.EndSession method
// adminMCPSessionManager already wraps, following this file's own
// established precedent (authValidator/adminAuthValidator are the same
// two-adapters-one-concrete-type shape) rather than having
// internal/adminmcp import internal/adminapi just to reuse its error
// type.
type adminMCPKiller struct{ gw *proxy.Gateway }

func (a adminMCPKiller) EndSession(ctx context.Context, id string) error {
	return a.gw.EndSession(ctx, id)
}

// nodeRegistrarAdapter adapts *proxy.Gateway, *authserver.AuthServer, and
// *pin.Scheduler together into adminapi.NodeRegistrar (issue #57,
// hot-reload) -- the one place that needs to know all three concrete
// components exist and fans a single admin add/remove call out to each.
// On AddNode: proxy first (routing) -- the only one of the three that
// can actually fail (validation, or an already-registered name); if it
// does, authserver/the pin scheduler are never touched, since there's
// no reason to make a node mintable or start pinning it when it isn't
// even routable. authserver.AddNode/pin.Scheduler.AddNode are both
// deliberately void, idempotent operations (a node name either is or
// isn't present; there's no other state to reject), so once proxy
// succeeds the rest can't fail either. RemoveNode mirrors this in
// reverse: all three removals always run regardless of proxy's own
// result -- removal should get as far as it can rather than leave a
// node fully live because one step errored.
type nodeRegistrarAdapter struct {
	gw   *proxy.Gateway
	as   *authserver.AuthServer
	pins *pin.Scheduler
}

func (a nodeRegistrarAdapter) AddNode(n config.Node) error {
	if err := a.gw.AddNode(n); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	a.as.AddNode(n.Name)
	// 0 (n.PinRefreshIntervalSeconds unset) means "use the scheduler's
	// own DefaultInterval" -- pin.Scheduler.AddNode's interval<=0
	// handling already does exactly that, mirroring how a node named in
	// config.json falls back the same way at startup.
	interval := time.Duration(n.PinRefreshIntervalSeconds) * time.Second
	a.pins.AddNode(n.Name, interval)
	return nil
}

func (a nodeRegistrarAdapter) RemoveNode(name string) error {
	err := a.gw.RemoveNode(name)
	a.as.RemoveNode(name)
	a.pins.RemoveNode(name)
	if err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	return nil
}

// localAdminAuthenticator and localAdminIntrospector adapt
// *authserver.AuthServer to adminapi.LocalAdminAuthenticator/
// SpiderSnoopIntrospector for standalone (no spider-snoop) deployments
// (issue #43) -- same composition-root adapter pattern as every other
// adapter in this file. Both wrap the same AuthServer: Login mints a
// local admin session token via LoginLocalAdmin, Introspect re-verifies
// one (including a fresh, live admin-group re-check) via
// ValidateLocalAdminSession -- the exact "verify this on every call"
// shape SpiderSnoopIntrospector already has, so internal/adminapi's own
// re-introspection-on-every-request code (checkUISessionCookie) needs no
// changes at all to work with this second implementation.
type localAdminAuthenticator struct{ as *authserver.AuthServer }

func (l localAdminAuthenticator) Login(ctx context.Context, username, password string) (string, error) {
	return l.as.LoginLocalAdmin(ctx, username, password)
}

type localAdminIntrospector struct{ as *authserver.AuthServer }

func (l localAdminIntrospector) Introspect(ctx context.Context, humanToken string) (adminapi.IntrospectionResult, error) {
	username, err := l.as.ValidateLocalAdminSession(ctx, humanToken)
	if err != nil {
		return adminapi.IntrospectionResult{}, err
	}
	return adminapi.IntrospectionResult{Username: username, Role: "admin"}, nil
}

// getOrCreateGroup resolves a group by name, creating it if it doesn't
// already exist -- both SeedAgents.Groups and Policies reference groups by
// name, auto-created rather than requiring a separate bootstrap step.
func getOrCreateGroup(db store.Store, name string) (store.Group, error) {
	g, err := db.CreateGroup(context.Background(), name)
	if err == nil {
		return g, nil
	}
	if !errors.Is(err, store.ErrConflict) {
		return store.Group{}, err
	}
	return db.GetGroupByName(context.Background(), name)
}

func applyPolicyConfig(ctx context.Context, db *store.SQLiteStore, policies []config.PolicyRule) error {
	managed, err := db.PoliciesManagedByAdmin(ctx)
	if err != nil {
		return err
	}
	if managed {
		slog.Info("using admin-managed policies from store")
		return nil
	}

	newPolicies := make([]store.NewPolicy, 0, len(policies))
	for _, p := range policies {
		g, err := getOrCreateGroup(db, p.Group)
		if err != nil {
			return fmt.Errorf("resolve policy group %q: %w", p.Group, err)
		}
		newPolicies = append(newPolicies, store.NewPolicy{
			GroupID:                g.ID,
			Node:                   p.Node,
			RuleType:               store.PolicyRuleType(p.RuleType),
			Methods:                p.Methods,
			Tools:                  p.Tools,
			RateLimitMaxCalls:      p.RateLimitMaxCalls,
			RateLimitWindowSeconds: p.RateLimitWindowSeconds,
			BlockOnScanFlag:        p.BlockOnScanFlag,
		})
	}
	applied, err := db.ReplaceConfigPolicies(ctx, newPolicies)
	if err != nil {
		return err
	}
	if applied {
		slog.Info("policy config applied", "rules", len(newPolicies))
	} else {
		slog.Info("using admin-managed policies from store")
	}
	return nil
}

// configNodeToStoreNode converts a config.json-declared node into the
// store.Node shape UpsertConfigNode accepts -- Source is left unset here,
// UpsertConfigNode always sets it to store.NodeSourceConfig itself
// (issue #15).
func configNodeToStoreNode(n config.Node) store.Node {
	sn := store.Node{Name: n.Name, Transport: n.Transport, Args: n.Args}
	if n.UpstreamURL != "" {
		sn.UpstreamURL = &n.UpstreamURL
	}
	if n.Command != "" {
		sn.Command = &n.Command
	}
	if n.PinRefreshIntervalSeconds > 0 {
		sn.PinRefreshIntervalSeconds = &n.PinRefreshIntervalSeconds
	}
	return sn
}

// storeNodeToConfigNode is configNodeToStoreNode's inverse -- once every
// node (config- and admin-sourced alike) lives in the store, this is how
// cmd/spidercob builds the config.Node list that proxy.New/
// authserver.Config.Nodes/the pin scheduler already know how to consume,
// with zero changes required inside any of those three packages
// (issue #15).
func storeNodeToConfigNode(n store.Node) config.Node {
	cn := config.Node{Name: n.Name, Transport: n.Transport, Args: n.Args}
	if n.UpstreamURL != nil {
		cn.UpstreamURL = *n.UpstreamURL
	}
	if n.Command != nil {
		cn.Command = *n.Command
	}
	if n.PinRefreshIntervalSeconds != nil {
		cn.PinRefreshIntervalSeconds = *n.PinRefreshIntervalSeconds
	}
	return cn
}

func main() {
	// "spidercob connect ..." (issue #52) dispatches to its own flag set
	// and code path entirely, before flag.Parse() ever runs on the
	// package-level FlagSet below -- flag.Parse() would otherwise choke
	// on "connect" as an unrecognized non-flag argument. Anything else
	// (no arguments, or an actual flag like "-config"/"-version") falls
	// straight through to exactly today's existing gateway-serving
	// behavior, byte-for-byte unchanged -- no existing invocation of
	// this binary breaks.
	if len(os.Args) > 1 && os.Args[1] == "connect" {
		runConnect(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		os.Exit(runProbe(os.Args[2:]))
	}

	cfgPath := flag.String("config", "config.json", "path to gateway config file")
	showVersion := flag.Bool("version", false, "print version information and exit")
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "Usage of %s:\n", os.Args[0])
		fmt.Fprintln(out, "  spidercob [-config path]     Serve the gateway (default)")
		fmt.Fprintln(out, "  spidercob -version           Print version information and exit")
		fmt.Fprintln(out, "  spidercob <command> [flags]  Run a command")
		fmt.Fprintln(out, "\nCommands:")
		fmt.Fprintln(out, "  connect  Run a local proxy that mints and refreshes gateway tokens (see spidercob connect --help)")
		fmt.Fprintln(out, "  probe    Run read-only security checks (see spidercob probe --help)")
		fmt.Fprintln(out, "\nFlags:")
		flag.PrintDefaults()
	}
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "-h", "--h", "-help", "--help":
			flag.CommandLine.SetOutput(os.Stdout)
		}
	}
	flag.Parse()

	// Commands are dispatched above, so any positional argument left here
	// is unknown.
	if flag.NArg() > 0 {
		fmt.Fprintf(flag.CommandLine.Output(), "spidercob: unknown command %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}

	// Checked before any config/store I/O -- "spidercob -version" must
	// never require a config file to exist (issue #49).
	if *showVersion {
		fmt.Printf("spidercob %s (commit %s, built %s)\n", version, commit, date)
		return
	}

	// Structured JSON logs to stdout — ship them anywhere (Loki, etc.)
	// with a log collector. See docs/observability.md.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		slog.Error("failed to load config", "path", *cfgPath, "err", err)
		os.Exit(1)
	}

	db, err := store.Open(cfg.StoreDBPath)
	if err != nil {
		slog.Error("failed to open store", "path", cfg.StoreDBPath, "err", err)
		os.Exit(1)
	}
	defer db.Close()

	identitySvc := identity.NewService(db)

	for _, seed := range cfg.SeedAgents {
		agent, err := identitySvc.CreateAgentWithCredentials(context.Background(), seed.ClientID, seed.ClientSecret, seed.Name)
		switch {
		case err == nil:
			slog.Info("seeded agent", "client_id", seed.ClientID, "name", seed.Name)
		case errors.Is(err, store.ErrConflict):
			// Already seeded on a previous startup -- fine, idempotent.
			// Group assignment below still needs the agent's ID, so fetch
			// the existing record rather than skipping the rest of this
			// iteration.
			agent, err = db.GetAgentByClientID(context.Background(), seed.ClientID)
			if err != nil {
				slog.Error("failed to look up already-seeded agent", "client_id", seed.ClientID, "err", err)
				os.Exit(1)
			}
		default:
			slog.Error("failed to seed agent", "client_id", seed.ClientID, "err", err)
			os.Exit(1)
		}
		for _, groupName := range seed.Groups {
			g, err := getOrCreateGroup(db, groupName)
			if err != nil {
				slog.Error("failed to resolve seed agent group", "group", groupName, "err", err)
				os.Exit(1)
			}
			if err := db.AssignAgentGroup(context.Background(), agent.ID, g.ID); err != nil {
				slog.Error("failed to assign seed agent to group", "client_id", seed.ClientID, "group", groupName, "err", err)
				os.Exit(1)
			}
		}
	}

	// SeedUsers (issue #21): the standalone-deployment (no spider-snoop)
	// bootstrap for local Mode A humans, CSV-sourced via
	// cfg.SeedUsersCSVPath. Mirrors the SeedAgents loop immediately
	// above exactly -- create-if-missing, group assignment always runs
	// (even for an already-seeded user, so adding a group to an
	// existing CSV row and restarting still takes effect), and an
	// existing user's password is never touched by a later run: a
	// store.ErrConflict here means "already provisioned," not "update
	// it," the same idempotency posture SeedAgents already has and
	// deliberately not Policies'/mcp_nodes' "config wins, update in
	// place" posture -- resetting a live human's password from a stale
	// or edited CSV would be a real security foot-gun, not a
	// convenience.
	for _, seed := range cfg.SeedUsers {
		user, err := identitySvc.CreateUser(context.Background(), seed.Username, seed.Password)
		switch {
		case err == nil:
			slog.Info("seeded user", "username", seed.Username)
		case errors.Is(err, store.ErrConflict):
			slog.Info("user already seeded, leaving existing password untouched", "username", seed.Username)
			user, err = db.GetUserByUsername(context.Background(), seed.Username)
			if err != nil {
				slog.Error("failed to look up already-seeded user", "username", seed.Username, "err", err)
				os.Exit(1)
			}
		default:
			slog.Error("failed to seed user", "username", seed.Username, "err", err)
			os.Exit(1)
		}
		for _, groupName := range seed.Groups {
			g, err := getOrCreateGroup(db, groupName)
			if err != nil {
				slog.Error("failed to resolve seed user group", "group", groupName, "err", err)
				os.Exit(1)
			}
			if err := db.AssignUserGroup(context.Background(), user.ID, g.ID); err != nil {
				slog.Error("failed to assign seed user to group", "username", seed.Username, "group", groupName, "err", err)
				os.Exit(1)
			}
		}
	}

	if err := applyPolicyConfig(context.Background(), db, cfg.Policies); err != nil {
		slog.Error("failed to apply policy config", "err", err)
		os.Exit(1)
	}

	// Node bootstrap (issue #15): config.json stays authoritative for its
	// own nodes -- each is upserted and deleted entries are pruned on startup
	// (store.UpsertConfigNode refuses to clobber a same-named node an
	// admin registered via the API instead). The FULL current set (config-
	// and admin-sourced alike) then replaces cfg.Nodes for every
	// downstream construction step below, so proxy.New/authserver.New/the
	// pin scheduler start with a complete picture even before hot-reload's
	// own live-registration path (issue #57) ever runs -- this bootstrap
	// loop only covers config.json's nodes on process start; a node
	// created via POST /admin/nodes while the gateway is already running
	// is applied live via nodeRegistrarAdapter at the point it's
	// registered, not through this loop.
	configNodeNames := make([]string, 0, len(cfg.Nodes))
	for _, n := range cfg.Nodes {
		if _, err := db.UpsertConfigNode(context.Background(), configNodeToStoreNode(n)); err != nil {
			slog.Error("failed to bootstrap config-defined node into the store", "node", n.Name, "err", err)
			os.Exit(1)
		}
		configNodeNames = append(configNodeNames, n.Name)
	}
	if err := db.PruneConfigNodes(context.Background(), configNodeNames); err != nil {
		slog.Error("failed to prune removed config-defined nodes from the store", "err", err)
		os.Exit(1)
	}
	storedNodes, err := db.ListNodes(context.Background())
	if err != nil {
		slog.Error("failed to list nodes", "err", err)
		os.Exit(1)
	}
	cfg.Nodes = make([]config.Node, 0, len(storedNodes))
	for _, n := range storedNodes {
		cfg.Nodes = append(cfg.Nodes, storeNodeToConfigNode(n))
	}

	nodeNames := make([]string, 0, len(cfg.Nodes))
	for _, n := range cfg.Nodes {
		nodeNames = append(nodeNames, n.Name)
	}

	var trust *idptrust.TrustStore
	if len(cfg.TrustedIdPs) > 0 {
		issuers := make([]idptrust.TrustedIssuer, 0, len(cfg.TrustedIdPs))
		for _, t := range cfg.TrustedIdPs {
			issuers = append(issuers, idptrust.TrustedIssuer{
				Issuer: t.Issuer, JWKSURL: t.JWKSURL, ExpectedAudience: t.ExpectedAudience,
			})
		}
		trust, err = idptrust.New(context.Background(), issuers)
		if err != nil {
			slog.Error("failed to build idptrust", "err", err)
			os.Exit(1)
		}
		slog.Info("Mode B (external IdP) enabled", "trusted_issuers", len(issuers))
	}

	as, err := authserver.New(context.Background(), authserver.Config{
		Issuer:                    cfg.Issuer,
		Nodes:                     nodeNames,
		Identity:                  identitySvc,
		Store:                     db,
		IdPTrust:                  trust,
		NHITokenTTL:               time.Duration(cfg.NHITokenTTLSeconds) * time.Second,
		HumanTokenTTL:             time.Duration(cfg.HumanTokenTTLSeconds) * time.Second,
		LocalSessionTTL:           time.Duration(cfg.LocalSessionTTLSeconds) * time.Second,
		AdminIntegrationClientIDs: cfg.AdminIntegrationClientIDs,
		LocalAdminGroup:           cfg.LocalAdminGroup,
	})
	if err != nil {
		slog.Error("failed to build authserver", "err", err)
		os.Exit(1)
	}

	gw, err := proxy.New(cfg, authValidator{as: as})
	if err != nil {
		slog.Error("failed to build proxy", "err", err)
		os.Exit(1)
	}
	if !cfg.DevAllowAllPolicy {
		// DevAllowAllPolicy, when set, is a blunt dev/CI-only escape hatch
		// (automation/run-e2e.sh) that must win outright -- it's not meant
		// to be quietly overridden by whatever real policy config happens
		// to also be present.
		gw.SetPolicy(policy.NewEvaluator(db))
	}

	// Tool pinning (issue #9): always wired in, independent of
	// DevAllowAllPolicy -- that flag exists to bypass the authorization
	// question ("who may call what"), pinning answers a different one
	// ("is the tool still what it was when it was first observed"), and
	// automation/run-e2e.sh needs both a permissive policy AND working
	// drift detection to actually exercise this feature end-to-end.
	pinRegistry := pin.NewRegistry(db)
	gw.SetPinRegistry(pinRegistry)

	// Per-MCP-request audit trail (issue #45): extends the hash-chained
	// audit_log (issue #23, previously wired only into internal/adminapi)
	// to actual proxied MCP traffic. Always wired in, independent of
	// DevAllowAllPolicy/pinning -- unlike those, auditing has no reason
	// to ever be conditionally disabled once a store exists to back it.
	gw.SetAuditRecorder(auditRecorderAdapter{store: db})

	// spidercob-admin (issue #59, design doc §9.1): the gateway as its
	// own MCP server, reached in-process (internal/proxy's
	// RegisterInProcessNode) through the exact same policy/scan/audit
	// pipeline every other node already goes through. Reserved and
	// always registered -- reachability is governed entirely by ordinary
	// policy (default-deny until an operator grants a group access to
	// it), the same "no separate on/off switch" posture every other
	// node's reachability already has. Deliberately NOT added to
	// pinScheduler below: its tools are defined in Go code, not fetched
	// from an external upstream, so "drift" for this node would only
	// ever mean a gateway binary upgrade changed a tool's schema, not a
	// rug-pull -- pinning it would incorrectly quarantine legitimate
	// admin tools after every such upgrade.
	adminMCP, err := adminmcp.New(adminmcp.Config{
		Store: db, Pins: pinRegistry, Fetch: gw.FetchToolsForPin, Sessions: adminMCPKiller{gw: gw},
	})
	if err != nil {
		slog.Error("failed to build spidercob-admin", "err", err)
		os.Exit(1)
	}
	gw.RegisterInProcessNode(adminmcp.ServerName, adminMCP.Handler())
	as.AddNode(adminmcp.ServerName)
	slog.Info("spidercob-admin registered", "node", adminmcp.ServerName)

	pinIntervals := make(map[string]time.Duration, len(cfg.Nodes))
	for _, n := range cfg.Nodes {
		if n.PinRefreshIntervalSeconds > 0 {
			pinIntervals[n.Name] = time.Duration(n.PinRefreshIntervalSeconds) * time.Second
		}
	}
	pinScheduler := pin.NewScheduler(pin.SchedulerConfig{
		Registry:        pinRegistry,
		Fetch:           gw.FetchToolsForPin,
		Nodes:           nodeNames,
		Intervals:       pinIntervals,
		DefaultInterval: time.Duration(cfg.PinRefreshIntervalSeconds) * time.Second,
		CheckInterval:   time.Duration(cfg.PinCheckIntervalSeconds) * time.Second,
	})
	pinScheduler.Start()
	defer pinScheduler.Stop()

	// Admin API (issue #13): mounted when either admin-auth mode is fully
	// configured -- spider-snoop integration (admin_integration_client_ids
	// + spider_snoop_base_url) or standalone local-admin mode
	// (local_admin_group). config.Load already refuses a half-configured
	// spider-snoop combination and refuses configuring both modes at
	// once, so AdminAPIEnabled() here is a clean on/off switch, and
	// exactly one of the two branches below ever applies.
	var adminAPI *adminapi.AdminAPI
	if cfg.AdminAPIEnabled() {
		var introspector adminapi.SpiderSnoopIntrospector
		var localAdmin adminapi.LocalAdminAuthenticator
		if cfg.LocalAdminGroup != "" {
			// Standalone mode (issue #43): both adapters wrap the same
			// *authserver.AuthServer -- Login mints a local admin
			// session token, Introspect re-verifies it (including a
			// fresh, live admin-group re-check) on every subsequent
			// request, the exact same "verify this on every call" shape
			// SpiderSnoopIntrospector already has.
			introspector = localAdminIntrospector{as: as}
			localAdmin = localAdminAuthenticator{as: as}
		} else {
			introspector = adminapi.NewCachingIntrospector(
				adminapi.NewHTTPIntrospector(cfg.SpiderSnoopBaseURL, time.Duration(cfg.SpiderSnoopIntrospectionTimeoutSeconds)*time.Second),
				time.Duration(cfg.SpiderSnoopIntrospectionCacheTTLSeconds)*time.Second,
			)
		}
		uiSessions := uisession.NewRegistry(uisession.RegistryConfig{
			MaxAge: time.Duration(cfg.AdminUISessionMaxAgeSeconds) * time.Second,
		})
		adminAPI, err = adminapi.New(adminapi.Config{
			Store:         db,
			Identity:      identitySvc,
			Authn:         adminAuthValidator{as: as},
			Introspector:  introspector,
			UISessions:    uiSessions,
			MCPSessions:   adminMCPSessionManager{gw: gw},
			LocalAdmin:    localAdmin,
			NodeRegistrar: nodeRegistrarAdapter{gw: gw, as: as, pins: pinScheduler},
		})
		if err != nil {
			slog.Error("failed to build adminapi", "err", err)
			os.Exit(1)
		}
		if cfg.LocalAdminGroup != "" {
			slog.Info("admin API enabled (standalone local-admin mode)", "local_admin_group", cfg.LocalAdminGroup)
		} else {
			slog.Info("admin API enabled", "spider_snoop_base_url", cfg.SpiderSnoopBaseURL, "integration_agents", len(cfg.AdminIntegrationClientIDs))
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if err := db.Ping(); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("store unavailable"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	})
	mux.Handle("/metrics", metrics.Handler())
	mux.Handle("/", as.Routes()) // /token, JWKS, RFC 9728 metadata
	mux.Handle("/mcp/", gw)
	// The admin UI (issue #17) is served unconditionally when built into
	// the binary -- no separate feature flag, matching the "ship the
	// mechanism now" posture the rest of Phase 4 already takes. It's
	// inert without the admin API actually being enabled: every /admin/*
	// call the UI makes still goes through the exact same dual-trust (or
	// cookie) gate below.
	mux.Handle("/ui/", webui.Handler())
	if adminAPI != nil {
		mux.Handle("/admin/", adminAPI.Routes())
	}

	slog.Info("spidercob gateway listening", "addr", cfg.Listen, "nodes", len(cfg.Nodes), "issuer", cfg.Issuer)
	if err := http.ListenAndServe(cfg.Listen, mux); err != nil {
		slog.Error("server exited", "err", err)
		os.Exit(1)
	}
}
