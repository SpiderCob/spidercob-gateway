package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeConfigCaps(t *testing.T) {
	prodCfg, err := NormalizeConfig(Config{
		TargetURL:   "https://example.com",
		Environment: EnvProd,
		MaxRPS:      50,
	})
	if err != nil {
		t.Fatalf("NormalizeConfig prod: %v", err)
	}
	if prodCfg.MaxRPS != ProdMaxRPSCap {
		t.Fatalf("prod MaxRPS = %v, want %v", prodCfg.MaxRPS, ProdMaxRPSCap)
	}
	if prodCfg.Concurrency != DefaultConcurrency {
		t.Fatalf("Concurrency = %d, want %d", prodCfg.Concurrency, DefaultConcurrency)
	}
	if prodCfg.RequestTimeout != DefaultRequestTimeout {
		t.Fatalf("RequestTimeout = %v, want %v", prodCfg.RequestTimeout, DefaultRequestTimeout)
	}
	if prodCfg.MaxBodyBytes != DefaultMaxBodyBytes {
		t.Fatalf("MaxBodyBytes = %d, want %d", prodCfg.MaxBodyBytes, DefaultMaxBodyBytes)
	}
	if prodCfg.MaxRunDuration != DefaultMaxRunDuration {
		t.Fatalf("MaxRunDuration = %v, want %v", prodCfg.MaxRunDuration, DefaultMaxRunDuration)
	}

	stagingCfg, err := NormalizeConfig(Config{
		TargetURL:   "https://staging.example.com",
		Environment: EnvStaging,
		MaxRPS:      25,
	})
	if err != nil {
		t.Fatalf("NormalizeConfig staging: %v", err)
	}
	if stagingCfg.MaxRPS != StagingMaxRPSCap {
		t.Fatalf("staging MaxRPS = %v, want %v", stagingCfg.MaxRPS, StagingMaxRPSCap)
	}
}

func TestSSRFBlocking(t *testing.T) {
	ctx := context.Background()

	blocked := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://127.0.0.1:8080/",
		"http://[::1]:8080/",
		"http://[fc00::1]/",
	}
	for _, u := range blocked {
		if _, err := ValidateAndResolveTarget(ctx, u, false, false); err == nil {
			t.Errorf("expected SSRF block for %s, got nil error", u)
		}
	}

	// --local allows loopback, still blocks metadata/private IPs.
	rt, err := ValidateAndResolveTarget(ctx, "http://127.0.0.1:8080/", false, true)
	if err != nil {
		t.Fatalf("expected --local to allow 127.0.0.1, got: %v", err)
	}
	if !rt.IsLoopback {
		t.Fatalf("expected IsLoopback=true")
	}
	if _, err := ValidateAndResolveTarget(ctx, "http://169.254.169.254/", false, true); err == nil {
		t.Fatalf("expected --local to still block metadata IP 169.254.169.254")
	}

	// --allow-private-ip allows private/metadata IPs.
	if _, err := ValidateAndResolveTarget(ctx, "http://10.0.0.1/", true, false); err != nil {
		t.Fatalf("expected --allow-private-ip to allow 10.0.0.1, got: %v", err)
	}
}

func TestReadOnlyMethodEnforcement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rt, err := ValidateAndResolveTarget(context.Background(), srv.URL, false, true)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	cfg, _ := NormalizeConfig(Config{TargetURL: srv.URL, Environment: EnvStaging, MaxRPS: 10})
	client := NewSafeClient(rt, cfg)
	defer client.Close()

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if _, err := client.Do(context.Background(), method, srv.URL, nil, ""); err == nil {
			t.Errorf("expected method %s to be blocked", method)
		}
	}
}

func TestNoCrossHostRedirect(t *testing.T) {
	var externalHits atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer external.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, external.URL+"/secret", http.StatusFound)
	}))
	defer target.Close()

	rt, err := ValidateAndResolveTarget(context.Background(), target.URL, false, true)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	cfg, _ := NormalizeConfig(Config{TargetURL: target.URL, Environment: EnvStaging, MaxRPS: 10})
	client := NewSafeClient(rt, cfg)
	defer client.Close()

	resp, err := client.Do(context.Background(), http.MethodGet, target.URL, nil, "")
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if externalHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times, want 0", externalHits.Load())
	}
}

func TestTimeoutEnforcement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rt, err := ValidateAndResolveTarget(context.Background(), srv.URL, false, true)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	cfg, _ := NormalizeConfig(Config{
		TargetURL:      srv.URL,
		Environment:    EnvStaging,
		MaxRPS:         10,
		RequestTimeout: 50 * time.Millisecond,
	})
	client := NewSafeClient(rt, cfg)
	defer client.Close()

	if _, err := client.Do(context.Background(), http.MethodGet, srv.URL, nil, ""); err == nil {
		t.Fatalf("expected timeout error, got nil")
	}
}

func TestRateLimitAbortOnThree429s(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Config{
		TargetURL:   srv.URL,
		TargetType:  TargetTypeHost,
		Environment: EnvStaging,
		MaxRPS:      10,
		Local:       true,
		RunID:       "run-429-test",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Status != RunStatusAbortedRateLimited {
		t.Fatalf("Status = %q, want %q", rep.Status, RunStatusAbortedRateLimited)
	}
	if hits.Load() != 3 {
		t.Fatalf("hits = %d, want 3 consecutive 429s before abort", hits.Load())
	}
}

func TestHostChecksPassAndFailAndAuditHeader(t *testing.T) {
	var sawAuditHeader atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(AuditHeaderName) == "safe-mode; run=run-host-1" {
			sawAuditHeader.Store(true)
		}
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "Express")
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Config{
		TargetURL:   srv.URL,
		TargetType:  TargetTypeHost,
		Environment: EnvStaging,
		MaxRPS:      10,
		Local:       true,
		RunID:       "run-host-1",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !sawAuditHeader.Load() {
		t.Fatalf("expected %s header on outbound requests", AuditHeaderName)
	}
	if !rep.LocalUnverified {
		t.Fatalf("expected LocalUnverified=true for --local loopback run")
	}
	if rep.Status != RunStatusCompleted {
		t.Fatalf("Status = %q, want completed", rep.Status)
	}

	byID := map[string]CheckResult{}
	for _, r := range rep.Results {
		byID[r.CheckID] = r
	}
	if byID["host.tls.certificate"].Status != StatusSkipped {
		t.Errorf("host.tls.certificate = %s, want skipped on http", byID["host.tls.certificate"].Status)
	}
	if byID["host.http.security_headers"].Status != StatusFail {
		t.Errorf("host.http.security_headers = %s, want fail", byID["host.http.security_headers"].Status)
	}
	if byID["host.http.banner_exposure"].Status != StatusFail {
		t.Errorf("host.http.banner_exposure = %s, want fail", byID["host.http.banner_exposure"].Status)
	}
	if byID["host.http.cors_misconfig"].Status != StatusFail {
		t.Errorf("host.http.cors_misconfig = %s, want fail", byID["host.http.cors_misconfig"].Status)
	}
}

func TestWebAPIChecksAndTokenRedaction(t *testing.T) {
	const secretA = "sc_secret_token_alpha_999"
	const secretB = "sc_secret_token_beta_888"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")

		auth := r.Header.Get("Authorization")
		if strings.Contains(r.URL.RawQuery, "not-a-valid-uuid") {
			w.WriteHeader(http.StatusBadRequest)
			// Echo token intentionally to prove redactor strips it from snippets too.
			_, _ = w.Write([]byte(`{"error":"invalid id","echo":"` + secretA + `"}`))
			return
		}
		if auth == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		if auth == "Bearer "+secretA || auth == "Bearer "+secretB {
			w.WriteHeader(http.StatusOK)
			// Deliberately return identical body for both tokens to trigger cross_account_read fail.
			_, _ = w.Write([]byte(`{"account_id":"acct-1","email":"owner@example.com"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Config{
		TargetURL:    srv.URL,
		TargetType:   TargetTypeWebAPI,
		Environment:  EnvStaging,
		MaxRPS:       10,
		Local:        true,
		Routes:       []string{"/api/v1/account"},
		ObjectRoutes: []string{"/api/v1/account"},
		TokenA:       secretA,
		TokenB:       secretB,
		RunID:        "run-api-1",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	byID := map[string]CheckResult{}
	for _, r := range rep.Results {
		byID[r.CheckID] = r
	}
	if byID["api.auth.unauthenticated_access"].Status != StatusPass {
		t.Errorf("unauthenticated_access = %s, want pass", byID["api.auth.unauthenticated_access"].Status)
	}
	if byID["api.auth.method_override"].Status != StatusPass {
		t.Errorf("method_override = %s, want pass", byID["api.auth.method_override"].Status)
	}
	if byID["api.cors_and_headers"].Status != StatusPass {
		t.Errorf("cors_and_headers = %s, want pass (%s)", byID["api.cors_and_headers"].Status, byID["api.cors_and_headers"].Summary)
	}
	if byID["api.error_leakage"].Status != StatusPass {
		t.Errorf("error_leakage = %s, want pass", byID["api.error_leakage"].Status)
	}
	if byID["api.authz.cross_account_read"].Status != StatusFail {
		t.Errorf("cross_account_read = %s, want fail", byID["api.authz.cross_account_read"].Status)
	}

	rawJSON, err := NewRedactor(secretA, secretB).MarshalRedactedJSON(rep)
	if err != nil {
		t.Fatalf("MarshalRedactedJSON: %v", err)
	}
	jsonStr := string(rawJSON)
	if strings.Contains(jsonStr, secretA) || strings.Contains(jsonStr, secretB) {
		t.Fatalf("redacted JSON leaked raw secret token:\n%s", jsonStr)
	}
	if !strings.Contains(jsonStr, "$SPIDERCOB_PROBE_TOKEN") {
		t.Fatalf("expected $SPIDERCOB_PROBE_TOKEN placeholder in redacted JSON")
	}
}
