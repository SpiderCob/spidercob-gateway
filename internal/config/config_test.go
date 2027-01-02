package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestLoad_DefaultsTransportToStreamableHTTP(t *testing.T) {
	path := writeConfig(t, `{"nodes":[{"name":"jira","upstream_url":"http://localhost:3001"}]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Nodes[0].Transport; got != TransportStreamableHTTP {
		t.Fatalf("Transport = %q, want %q", got, TransportStreamableHTTP)
	}
}

func TestLoad_StdioNodeRequiresCommand(t *testing.T) {
	path := writeConfig(t, `{"nodes":[{"name":"local","transport":"stdio"}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a stdio node with no command, got nil")
	}
}

func TestLoad_StdioNodeWithCommandIsValid(t *testing.T) {
	path := writeConfig(t, `{"nodes":[{"name":"local","transport":"stdio","command":"go","args":["run","./testdata/echoserver"]}]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	n := cfg.Nodes[0]
	if n.Transport != TransportStdio || n.Command != "go" || len(n.Args) != 2 {
		t.Fatalf("unexpected node: %+v", n)
	}
}

func TestLoad_StreamableHTTPNodeRequiresUpstreamURL(t *testing.T) {
	path := writeConfig(t, `{"nodes":[{"name":"jira"}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a streamable_http node with no upstream_url, got nil")
	}
}

func TestLoad_NodeRejectsRelativeUpstreamURL(t *testing.T) {
	path := writeConfig(t, `{"nodes":[{"name":"jira","upstream_url":"mcp"}]}`)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "upstream_url") {
		t.Fatalf("Load: err = %v, want an upstream_url validation error", err)
	}
}

func TestLoad_IdentityDefaultsApplied(t *testing.T) {
	path := writeConfig(t, `{"listen":":9090","nodes":[]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Issuer != "http://localhost:9090" {
		t.Fatalf("Issuer = %q, want http://localhost:9090", cfg.Issuer)
	}
	if cfg.StoreDBPath != DefaultStoreDBPath {
		t.Fatalf("StoreDBPath = %q, want %q", cfg.StoreDBPath, DefaultStoreDBPath)
	}
	if cfg.NHITokenTTLSeconds != DefaultNHITokenTTLSeconds {
		t.Fatalf("NHITokenTTLSeconds = %d, want %d", cfg.NHITokenTTLSeconds, DefaultNHITokenTTLSeconds)
	}
	if cfg.HumanTokenTTLSeconds != DefaultHumanTokenTTLSeconds {
		t.Fatalf("HumanTokenTTLSeconds = %d, want %d", cfg.HumanTokenTTLSeconds, DefaultHumanTokenTTLSeconds)
	}
	if cfg.LocalSessionTTLSeconds != DefaultLocalSessionTTLSeconds {
		t.Fatalf("LocalSessionTTLSeconds = %d, want %d", cfg.LocalSessionTTLSeconds, DefaultLocalSessionTTLSeconds)
	}
	if cfg.PinRefreshIntervalSeconds != DefaultPinRefreshIntervalSeconds {
		t.Fatalf("PinRefreshIntervalSeconds = %d, want %d", cfg.PinRefreshIntervalSeconds, DefaultPinRefreshIntervalSeconds)
	}
	if cfg.PinCheckIntervalSeconds != DefaultPinCheckIntervalSeconds {
		t.Fatalf("PinCheckIntervalSeconds = %d, want %d", cfg.PinCheckIntervalSeconds, DefaultPinCheckIntervalSeconds)
	}
}

func TestLoad_PinRefreshIntervalOverridesApplied(t *testing.T) {
	path := writeConfig(t, `{"nodes":[
		{"name":"jira","upstream_url":"http://localhost:3001","pin_refresh_interval_seconds":60},
		{"name":"slack","upstream_url":"http://localhost:3002"}
	],"pin_refresh_interval_seconds":900,"pin_check_interval_seconds":5}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PinRefreshIntervalSeconds != 900 {
		t.Fatalf("config-level PinRefreshIntervalSeconds = %d, want 900", cfg.PinRefreshIntervalSeconds)
	}
	if cfg.PinCheckIntervalSeconds != 5 {
		t.Fatalf("PinCheckIntervalSeconds = %d, want 5", cfg.PinCheckIntervalSeconds)
	}
	if cfg.Nodes[0].PinRefreshIntervalSeconds != 60 {
		t.Fatalf("jira's node-level override = %d, want 60", cfg.Nodes[0].PinRefreshIntervalSeconds)
	}
	if cfg.Nodes[1].PinRefreshIntervalSeconds != 0 {
		t.Fatalf("slack's node-level override = %d, want 0 (unset, falls back to config-level default)", cfg.Nodes[1].PinRefreshIntervalSeconds)
	}
}

func TestLoad_ScanDetectEmailPhoneDefaultOff(t *testing.T) {
	path := writeConfig(t, `{"nodes":[]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ScanDetectEmail {
		t.Fatal("ScanDetectEmail = true, want false (off by default)")
	}
	if cfg.ScanDetectPhone {
		t.Fatal("ScanDetectPhone = true, want false (off by default)")
	}
}

func TestLoad_ScanDetectEmailPhoneOptIn(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"scan_detect_email":true,"scan_detect_phone":true}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.ScanDetectEmail {
		t.Fatal("ScanDetectEmail = false, want true")
	}
	if !cfg.ScanDetectPhone {
		t.Fatal("ScanDetectPhone = false, want true")
	}
}

func TestLoad_AdminAPIDisabledByDefault(t *testing.T) {
	path := writeConfig(t, `{"nodes":[]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.AdminAPIEnabled() {
		t.Fatal("AdminAPIEnabled() = true, want false when neither field is set")
	}
}

func TestLoad_AdminAPIEnabledWithBothFieldsSet(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"admin_integration_client_ids":["agt_spidersnoop"],"spider_snoop_base_url":"http://spider-snoop.internal:8000"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AdminAPIEnabled() {
		t.Fatal("AdminAPIEnabled() = false, want true when both fields are set")
	}
	if len(cfg.AdminIntegrationClientIDs) != 1 || cfg.AdminIntegrationClientIDs[0] != "agt_spidersnoop" {
		t.Fatalf("AdminIntegrationClientIDs = %v, want [agt_spidersnoop]", cfg.AdminIntegrationClientIDs)
	}
	if cfg.SpiderSnoopIntrospectionTimeoutSeconds != DefaultSpiderSnoopIntrospectionTimeoutSeconds {
		t.Fatalf("SpiderSnoopIntrospectionTimeoutSeconds = %d, want default %d", cfg.SpiderSnoopIntrospectionTimeoutSeconds, DefaultSpiderSnoopIntrospectionTimeoutSeconds)
	}
	if cfg.SpiderSnoopIntrospectionCacheTTLSeconds != DefaultSpiderSnoopIntrospectionCacheTTLSeconds {
		t.Fatalf("SpiderSnoopIntrospectionCacheTTLSeconds = %d, want default %d", cfg.SpiderSnoopIntrospectionCacheTTLSeconds, DefaultSpiderSnoopIntrospectionCacheTTLSeconds)
	}
	if cfg.AdminUISessionMaxAgeSeconds != DefaultAdminUISessionMaxAgeSeconds {
		t.Fatalf("AdminUISessionMaxAgeSeconds = %d, want default %d", cfg.AdminUISessionMaxAgeSeconds, DefaultAdminUISessionMaxAgeSeconds)
	}
}

func TestLoad_AdminAPIEnabledByLocalAdminGroupAlone(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"local_admin_group":"admin"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AdminAPIEnabled() {
		t.Fatal("AdminAPIEnabled() = false, want true when local_admin_group alone is set")
	}
	if cfg.LocalAdminGroup != "admin" {
		t.Fatalf("LocalAdminGroup = %q, want admin", cfg.LocalAdminGroup)
	}
	if cfg.AdminUISessionMaxAgeSeconds != DefaultAdminUISessionMaxAgeSeconds {
		t.Fatalf("AdminUISessionMaxAgeSeconds = %d, want default %d (uisession.Registry is shared by both admin-auth modes)", cfg.AdminUISessionMaxAgeSeconds, DefaultAdminUISessionMaxAgeSeconds)
	}
	// Spider-snoop-specific defaults must not be silently populated just
	// because the admin API is enabled via the *other* mode -- they're
	// meaningless without a spider-snoop integration to bound.
	if cfg.SpiderSnoopIntrospectionTimeoutSeconds != 0 {
		t.Fatalf("SpiderSnoopIntrospectionTimeoutSeconds = %d, want 0 (local-admin mode, no spider-snoop)", cfg.SpiderSnoopIntrospectionTimeoutSeconds)
	}
}

func TestLoad_LocalAdminGroupAndSpiderSnoopIntegrationTogetherRejected(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"local_admin_group":"admin","admin_integration_client_ids":["agt_spidersnoop"],"spider_snoop_base_url":"http://spider-snoop.internal:8000"}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error when local_admin_group and spider-snoop integration are both configured")
	}
}

func TestLoad_AdminAPIOverridesApplied(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"admin_integration_client_ids":["agt_spidersnoop"],"spider_snoop_base_url":"http://spider-snoop.internal:8000","spider_snoop_introspection_timeout_seconds":2,"spider_snoop_introspection_cache_ttl_seconds":10,"admin_ui_session_max_age_seconds":3600}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SpiderSnoopIntrospectionTimeoutSeconds != 2 {
		t.Fatalf("SpiderSnoopIntrospectionTimeoutSeconds = %d, want 2", cfg.SpiderSnoopIntrospectionTimeoutSeconds)
	}
	if cfg.SpiderSnoopIntrospectionCacheTTLSeconds != 10 {
		t.Fatalf("SpiderSnoopIntrospectionCacheTTLSeconds = %d, want 10", cfg.SpiderSnoopIntrospectionCacheTTLSeconds)
	}
	if cfg.AdminUISessionMaxAgeSeconds != 3600 {
		t.Fatalf("AdminUISessionMaxAgeSeconds = %d, want 3600", cfg.AdminUISessionMaxAgeSeconds)
	}
}

func TestLoad_AdminAPIHalfConfiguredFailsLoudly(t *testing.T) {
	cases := []string{
		`{"nodes":[],"admin_integration_client_ids":["agt_spidersnoop"]}`,
		`{"nodes":[],"spider_snoop_base_url":"http://spider-snoop.internal:8000"}`,
	}
	for _, body := range cases {
		t.Run(body, func(t *testing.T) {
			path := writeConfig(t, body)
			if _, err := Load(path); err == nil {
				t.Fatal("expected an error for a half-configured admin API integration, got nil")
			}
		})
	}
}

func TestLoad_SeedAgentRequiresAllFields(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"seed_agents":[{"client_id":"a"}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a seed_agents entry missing client_secret/name")
	}
}

func TestLoad_ValidSeedAgentAccepted(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"seed_agents":[{"client_id":"a","client_secret":"s","name":"n"}]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.SeedAgents) != 1 || cfg.SeedAgents[0].ClientID != "a" {
		t.Fatalf("SeedAgents = %+v", cfg.SeedAgents)
	}
}

func TestLoad_SeedAgentGroupsAccepted(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"seed_agents":[{"client_id":"a","client_secret":"s","name":"n","groups":["engineering","sre"]}]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.SeedAgents[0].Groups) != 2 {
		t.Fatalf("SeedAgents[0].Groups = %v", cfg.SeedAgents[0].Groups)
	}
}

func TestLoad_PolicyRequiresGroupAndNode(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"policies":[{"rule_type":"allow"}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a policies entry missing group/node")
	}
}

func TestLoad_PolicyRequiresValidRuleType(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"policies":[{"group":"eng","node":"jira","rule_type":"maybe"}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an invalid rule_type")
	}
}

func TestLoad_PolicyRateLimitFieldsMustBePaired(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"policies":[{"group":"eng","node":"jira","rule_type":"allow","rate_limit_max_calls":10}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error when rate_limit_max_calls is set without rate_limit_window_seconds")
	}
}

func TestLoad_PolicyRateLimitMaxCallsMustBePositive(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"policies":[{"group":"eng","node":"jira","rule_type":"allow","rate_limit_max_calls":0,"rate_limit_window_seconds":60}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for rate_limit_max_calls = 0")
	}
}

func TestLoad_PolicyRateLimitMaxCallsRejectsNegative(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"policies":[{"group":"eng","node":"jira","rule_type":"allow","rate_limit_max_calls":-1,"rate_limit_window_seconds":60}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a negative rate_limit_max_calls")
	}
}

func TestLoad_PolicyRateLimitWindowSecondsMustBePositive(t *testing.T) {
	// window_seconds = 0 would effectively disable the window entirely --
	// silently surprising, not an intentional "always allow" escape hatch.
	path := writeConfig(t, `{"nodes":[],"policies":[{"group":"eng","node":"jira","rule_type":"allow","rate_limit_max_calls":10,"rate_limit_window_seconds":0}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for rate_limit_window_seconds = 0")
	}
}

func TestLoad_ValidPolicyAccepted(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"policies":[
		{"group":"eng","node":"jira","rule_type":"allow","methods":["tools/call"],"tools":["search_issues"],
		 "rate_limit_max_calls":10,"rate_limit_window_seconds":60,"block_on_scan_flag":true}
	]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Policies) != 1 {
		t.Fatalf("Policies = %+v", cfg.Policies)
	}
	p := cfg.Policies[0]
	if p.Group != "eng" || p.Node != "jira" || p.RuleType != "allow" || !p.BlockOnScanFlag {
		t.Fatalf("unexpected policy: %+v", p)
	}
	if p.RateLimitMaxCalls == nil || *p.RateLimitMaxCalls != 10 {
		t.Fatalf("RateLimitMaxCalls = %v", p.RateLimitMaxCalls)
	}
}

func TestLoad_TrustedIdPRequiresAllFields(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"trusted_idps":[{"issuer":"https://idp.example.com"}]}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a trusted_idps entry missing jwks_url/expected_audience")
	}
}

func TestLoad_ValidTrustedIdPAccepted(t *testing.T) {
	path := writeConfig(t, `{"nodes":[],"trusted_idps":[{"issuer":"https://idp.example.com","jwks_url":"https://idp.example.com/jwks","expected_audience":"https://gw.test"}]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.TrustedIdPs) != 1 || cfg.TrustedIdPs[0].Issuer != "https://idp.example.com" {
		t.Fatalf("TrustedIdPs = %+v", cfg.TrustedIdPs)
	}
}

// TestLoad_DefaultIssuerWithBareListenPort mirrors the existing default
// behavior for the common ":8080"-style listen value -- must keep
// working exactly as before after the fix below.
func TestLoad_DefaultIssuerWithBareListenPort(t *testing.T) {
	path := writeConfig(t, `{"listen":":8080","nodes":[]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Issuer != "http://localhost:8080" {
		t.Fatalf("Issuer = %q, want http://localhost:8080", cfg.Issuer)
	}
}

// TestLoad_DefaultIssuerWithExplicitHostInListen guards against the real
// bug Copilot's review flagged on PR #4: naive string concatenation
// ("http://localhost" + Listen) produces an invalid issuer URL
// (http://localhost0.0.0.0:8080) when listen names an explicit host,
// not just a bare port.
func TestLoad_DefaultIssuerWithExplicitHostInListen(t *testing.T) {
	path := writeConfig(t, `{"listen":"0.0.0.0:8080","nodes":[]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Issuer != "http://localhost:8080" {
		t.Fatalf("Issuer = %q, want http://localhost:8080 (the listen host is not a meaningful client-facing hostname)", cfg.Issuer)
	}
}

func TestLoad_ExplicitIssuerNotOverridden(t *testing.T) {
	path := writeConfig(t, `{"issuer":"https://gateway.example.com","nodes":[]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Issuer != "https://gateway.example.com" {
		t.Fatalf("Issuer = %q, want the explicit value preserved", cfg.Issuer)
	}
}
