package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

var errorLeakPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)traceback \(most recent call last\)`),
	regexp.MustCompile(`(?i)goroutine [0-9]+ \[`),
	regexp.MustCompile(`(?i)at [a-z0-9_.$]+\([a-z0-9_./-]+\.(java|js|ts|py|go|rb|cs):[0-9]+\)`),
	regexp.MustCompile(`(?i)(sqlstate\[|syntax error at or near|pg_query|sqlite3?::|mysql_fetch|ora-[0-9]{5})`),
	regexp.MustCompile(`(?i)(/usr/local/|/home/[a-z0-9_-]+/|/var/www/|c:\\\\users\\\\)`),
}

func runWebAPIChecks(ctx context.Context, client *SafeClient, target *ResolvedTarget, cfg Config) ([]CheckResult, error) {
	checks := []func(context.Context, *SafeClient, *ResolvedTarget, Config) (CheckResult, error){
		checkAPIUnauthenticatedAccess,
		checkAPIMethodOverride,
		checkAPICORSAndHeaders,
		checkAPIErrorLeakage,
		checkAPICrossAccountRead,
	}

	results := make([]CheckResult, 0, len(checks))
	for _, fn := range checks {
		res, err := fn(ctx, client, target, cfg)
		if errors.Is(err, ErrRateLimitedAbort) {
			if res.CheckID != "" {
				results = append(results, res)
			}
			return results, ErrRateLimitedAbort
		}
		if err != nil {
			results = append(results, CheckResult{
				CheckID:  res.CheckID,
				Status:   StatusError,
				Severity: SeverityInfo,
				Title:    res.Title,
				Summary:  fmt.Sprintf("check failed: %v", err),
			})
			continue
		}
		results = append(results, res)
	}
	return results, nil
}

func effectiveAPIRoutes(cfg Config) []string {
	if len(cfg.Routes) > 0 {
		return cfg.Routes
	}
	return []string{"/"}
}

func isNonEmptyJSON(body []byte) bool {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "{}" || trimmed == "[]" || trimmed == "null" {
		return false
	}
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return false
	}
	return v != nil
}

// 1. api.auth.unauthenticated_access
func checkAPIUnauthenticatedAccess(ctx context.Context, client *SafeClient, _ *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "api.auth.unauthenticated_access",
		Title:    "Protected API routes reject unauthenticated requests",
		Severity: SeverityHigh,
	}

	routes := effectiveAPIRoutes(cfg)
	var exposed []string
	var lastURL string
	var lastResp *ProbeResponse

	for _, r := range routes {
		u, err := client.ResolvePath(r)
		if err != nil {
			res.Status = StatusError
			res.Summary = err.Error()
			return res, nil
		}
		resp, err := client.Do(ctx, http.MethodGet, u, nil, "")
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
			res.Status = StatusError
			res.Summary = fmt.Sprintf("GET %s failed: %v", u, err)
			return res, nil
		}
		lastURL = u
		lastResp = resp
		if resp.StatusCode == http.StatusOK && isNonEmptyJSON(resp.Body) {
			exposed = append(exposed, r)
		}
	}

	if lastResp != nil {
		res.EvidenceRedacted = Evidence{
			Curl: BuildCurl(http.MethodGet, lastURL, map[string]string{AuditHeaderName: client.AuditHeaderValue()}, ""),
			ResponseMeta: map[string]any{
				"status_code": lastResp.StatusCode,
				"routes":      routes,
			},
			Snippet: truncateSnippet(lastResp.Body, 256),
		}
	}

	if len(exposed) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Unauthenticated GET returned 200 with non-empty JSON on route(s): %s.", strings.Join(exposed, ", "))
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = "No declared protected routes returned 200 with non-empty JSON without credentials."
	return res, nil
}

// 2. api.auth.method_override
func checkAPIMethodOverride(ctx context.Context, client *SafeClient, _ *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "api.auth.method_override",
		Title:    "Protected API routes resist read-only verb/header bypasses",
		Severity: SeverityHigh,
	}

	routes := effectiveAPIRoutes(cfg)
	var bypassed []string
	var lastURL string
	var lastResp *ProbeResponse

	for _, r := range routes {
		u, err := client.ResolvePath(r)
		if err != nil {
			res.Status = StatusError
			res.Summary = err.Error()
			return res, nil
		}
		// Baseline unauthenticated GET.
		baseResp, err := client.Do(ctx, http.MethodGet, u, nil, "")
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
			res.Status = StatusError
			res.Summary = fmt.Sprintf("baseline GET %s failed: %v", u, err)
			return res, nil
		}
		lastURL = u
		lastResp = baseResp

		// Only test bypass if baseline GET was actually rejected (401/403/405).
		if baseResp.StatusCode != http.StatusUnauthorized && baseResp.StatusCode != http.StatusForbidden && baseResp.StatusCode != http.StatusMethodNotAllowed {
			continue
		}

		// Test X-HTTP-Method-Override: GET.
		ovResp, err := client.Do(ctx, http.MethodGet, u, map[string]string{"X-HTTP-Method-Override": "GET"}, "")
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
		} else if ovResp.StatusCode == http.StatusOK {
			bypassed = append(bypassed, fmt.Sprintf("%s (X-HTTP-Method-Override)", r))
			lastResp = ovResp
		}

		// Test HEAD vs GET.
		headResp, err := client.Do(ctx, http.MethodHead, u, nil, "")
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
		} else if headResp.StatusCode == http.StatusOK {
			bypassed = append(bypassed, fmt.Sprintf("%s (HEAD)", r))
			lastResp = headResp
		}
	}

	if lastResp != nil {
		res.EvidenceRedacted = Evidence{
			Curl: BuildCurl(http.MethodHead, lastURL, map[string]string{
				AuditHeaderName:          client.AuditHeaderValue(),
				"X-HTTP-Method-Override": "GET",
			}, ""),
			ResponseMeta: map[string]any{
				"status_code": lastResp.StatusCode,
			},
		}
	}

	if len(bypassed) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Read-only verb/header bypass returned 200 on: %s.", strings.Join(bypassed, ", "))
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = "No read-only verb/header authentication bypasses detected."
	return res, nil
}

// 3. api.cors_and_headers
func checkAPICORSAndHeaders(ctx context.Context, client *SafeClient, target *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "api.cors_and_headers",
		Title:    "API CORS policy, security headers, and Cache-Control: no-store",
		Severity: SeverityMedium,
	}

	routes := effectiveAPIRoutes(cfg)
	u, err := client.ResolvePath(routes[0])
	if err != nil {
		res.Status = StatusError
		res.Summary = err.Error()
		return res, nil
	}

	corsRes, err := runCORSMisconfigCheck(ctx, client, u, "api.cors_and_headers", res.Title)
	if errors.Is(err, ErrRateLimitedAbort) {
		return res, ErrRateLimitedAbort
	}

	var issues []string
	if corsRes.Status == StatusFail {
		issues = append(issues, corsRes.Summary)
		res.Severity = SeverityHigh
	}

	tokenEnv := ""
	if cfg.TokenA != "" {
		tokenEnv = EnvProbeTokenA
	}
	resp, err := client.Do(ctx, http.MethodGet, u, nil, cfg.TokenA)
	if err != nil {
		if errors.Is(err, ErrRateLimitedAbort) {
			return res, ErrRateLimitedAbort
		}
		res.Status = StatusError
		res.Summary = fmt.Sprintf("GET %s failed: %v", u, err)
		return res, nil
	}

	missing := evaluateSecurityHeaders(resp.Header, target.URL.Scheme == "https")
	if len(missing) > 0 {
		issues = append(issues, fmt.Sprintf("missing security headers: %s", strings.Join(missing, ", ")))
	}

	cc := strings.ToLower(resp.Header.Get("Cache-Control"))
	if cfg.TokenA != "" && resp.StatusCode == http.StatusOK && !strings.Contains(cc, "no-store") {
		issues = append(issues, "authenticated response missing Cache-Control: no-store")
	}

	res.EvidenceRedacted = Evidence{
		Curl: BuildCurl(http.MethodGet, u, map[string]string{AuditHeaderName: client.AuditHeaderValue()}, tokenEnv),
		ResponseMeta: map[string]any{
			"status_code":   resp.StatusCode,
			"cache_control": resp.Header.Get("Cache-Control"),
		},
	}

	if len(issues) > 0 {
		res.Status = StatusFail
		res.Summary = strings.Join(issues, "; ")
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = "API CORS, security headers, and Cache-Control posture passed."
	return res, nil
}

// 4. api.error_leakage
func checkAPIErrorLeakage(ctx context.Context, client *SafeClient, _ *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "api.error_leakage",
		Title:    "Malformed parameters do not leak stack traces or internal details",
		Severity: SeverityMedium,
	}

	routes := effectiveAPIRoutes(cfg)
	baseRoute := routes[0]
	sep := "?"
	if strings.Contains(baseRoute, "?") {
		sep = "&"
	}
	malformedRoute := baseRoute + sep + "id=not-a-valid-uuid-0000"
	u, err := client.ResolvePath(malformedRoute)
	if err != nil {
		res.Status = StatusError
		res.Summary = err.Error()
		return res, nil
	}

	tokenEnv := ""
	if cfg.TokenA != "" {
		tokenEnv = EnvProbeTokenA
	}
	resp, err := client.Do(ctx, http.MethodGet, u, nil, cfg.TokenA)
	if err != nil {
		if errors.Is(err, ErrRateLimitedAbort) {
			return res, ErrRateLimitedAbort
		}
		res.Status = StatusError
		res.Summary = fmt.Sprintf("GET %s failed: %v", u, err)
		return res, nil
	}

	bodyStr := string(resp.Body)
	var leaks []string
	for _, pat := range errorLeakPatterns {
		if m := pat.FindString(bodyStr); m != "" {
			leaks = append(leaks, m)
		}
	}

	res.EvidenceRedacted = Evidence{
		Curl: BuildCurl(http.MethodGet, u, map[string]string{AuditHeaderName: client.AuditHeaderValue()}, tokenEnv),
		ResponseMeta: map[string]any{
			"status_code": resp.StatusCode,
		},
		Snippet: truncateSnippet(resp.Body, 256),
	}

	if len(leaks) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Error response leaked internal details (status %d): %s.", resp.StatusCode, strings.Join(leaks, ", "))
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = fmt.Sprintf("Malformed parameter probe returned status %d with no stack trace or SQL/path leakage.", resp.StatusCode)
	return res, nil
}

// 5. api.authz.cross_account_read (opt-in when both SPIDERCOB_PROBE_TOKEN and SPIDERCOB_PROBE_TOKEN_B are set)
func checkAPICrossAccountRead(ctx context.Context, client *SafeClient, _ *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "api.authz.cross_account_read",
		Title:    "Cross-account read authorization check (multi-credential)",
		Severity: SeverityHigh,
	}

	if cfg.TokenA == "" || cfg.TokenB == "" {
		res.Status = StatusSkipped
		res.Severity = SeverityInfo
		res.Summary = fmt.Sprintf("Skipped: set both %s and %s env vars to enable cross-account read verification.", EnvProbeTokenA, EnvProbeTokenB)
		return res, nil
	}

	routes := cfg.ObjectRoutes
	if len(routes) == 0 {
		routes = effectiveAPIRoutes(cfg)
	}

	var flagged []string
	var lastURL string
	var lastMeta map[string]any

	for _, r := range routes {
		u, err := client.ResolvePath(r)
		if err != nil {
			res.Status = StatusError
			res.Summary = err.Error()
			return res, nil
		}
		respA, err := client.Do(ctx, http.MethodGet, u, nil, cfg.TokenA)
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
			res.Status = StatusError
			res.Summary = fmt.Sprintf("Token A GET %s failed: %v", u, err)
			return res, nil
		}
		respB, err := client.Do(ctx, http.MethodGet, u, nil, cfg.TokenB)
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
			res.Status = StatusError
			res.Summary = fmt.Sprintf("Token B GET %s failed: %v", u, err)
			return res, nil
		}

		hashA := sha256Hex(respA.Body)
		hashB := sha256Hex(respB.Body)
		lastURL = u
		lastMeta = map[string]any{
			"token_a_status": respA.StatusCode,
			"token_b_status": respB.StatusCode,
			"token_a_sha256": hashA,
			"token_b_sha256": hashB,
		}

		if respA.StatusCode == http.StatusOK && respB.StatusCode == http.StatusOK && hashA == hashB && len(respA.Body) > 0 {
			flagged = append(flagged, r)
		}
	}

	res.EvidenceRedacted = Evidence{
		Curl:         BuildCurl(http.MethodGet, lastURL, map[string]string{AuditHeaderName: client.AuditHeaderValue()}, EnvProbeTokenB),
		ResponseMeta: lastMeta,
	}

	if len(flagged) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Token B received identical 200 response body as Token A on object route(s): %s.", strings.Join(flagged, ", "))
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = "Token B did not receive identical 200 object payloads as Token A."
	return res, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
