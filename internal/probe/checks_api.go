package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
				if res.Status == "" {
					res.Status = StatusSkipped
					res.Summary = "Check interrupted by rate-limit abort."
				}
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

func effectiveAPIRoutes(cfg Config, target *ResolvedTarget) []string {
	if len(cfg.Routes) > 0 {
		return cfg.Routes
	}
	if target != nil && target.URL != nil && target.URL.EscapedPath() != "" {
		ep := target.URL.EscapedPath()
		if target.URL.RawQuery != "" {
			return []string{ep + "?" + target.URL.RawQuery}
		}
		return []string{ep}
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

func finishRouteCheck(res CheckResult, err error) (CheckResult, error) {
	if errors.Is(err, ErrRateLimitedAbort) {
		return res, ErrRateLimitedAbort
	}
	if err != nil {
		if res.Status == StatusFail {
			res.Summary += fmt.Sprintf(" Remaining routes not checked: %v.", err)
		} else {
			res.Status = StatusError
			res.Summary = err.Error()
		}
	}
	return res, nil
}

// 1. api.auth.unauthenticated_access
func checkAPIUnauthenticatedAccess(ctx context.Context, client *SafeClient, _ *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "api.auth.unauthenticated_access",
		Title:    "Protected API routes reject unauthenticated requests",
		Severity: SeverityHigh,
	}

	routes := cfg.Routes
	if len(routes) == 0 {
		res.Status = StatusSkipped
		res.Severity = SeverityInfo
		res.Summary = "No protected routes declared with -route."
		return res, nil
	}
	var exposed []string
	var lastURL string
	var lastResp *ProbeResponse
	var routeErr error

	for _, r := range routes {
		u, err := client.ResolvePath(r)
		if err != nil {
			routeErr = err
			break
		}
		resp, err := client.Do(ctx, http.MethodGet, u, nil, "")
		if err != nil {
			routeErr = fmt.Errorf("GET %s failed: %w", u, err)
			break
		}
		finding := resp.StatusCode == http.StatusOK && isNonEmptyJSON(resp.Body)
		if finding || len(exposed) == 0 {
			lastURL, lastResp = u, resp
		}
		if finding {
			exposed = append(exposed, r)
		}
	}

	if len(exposed) == 0 && routeErr != nil {
		return finishRouteCheck(res, routeErr)
	}
	if lastResp != nil {
		redactor := NewRedactor(cfg.TokenA, cfg.TokenB)
		res.EvidenceRedacted = Evidence{
			Curl: BuildCurl(http.MethodGet, lastURL, map[string]string{AuditHeaderName: client.AuditHeaderValue()}, ""),
			ResponseMeta: map[string]any{
				"status_code": lastResp.StatusCode,
				"routes":      routes,
			},
			Snippet: truncateSnippet([]byte(redactor.RedactString(string(lastResp.Body))), 256),
		}
	}

	if len(exposed) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Unauthenticated GET returned 200 with non-empty JSON on route(s): %s.", strings.Join(exposed, ", "))
		return finishRouteCheck(res, routeErr)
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

	routes := cfg.Routes
	if len(routes) == 0 {
		res.Status = StatusSkipped
		res.Severity = SeverityInfo
		res.Summary = "No protected routes declared with -route."
		return res, nil
	}
	var bypassed []string
	var evidenceURL string
	var evidenceMethod string
	var evidenceHeaders map[string]string
	var evidenceStatus int
	var routeErr error

	for _, r := range routes {
		u, err := client.ResolvePath(r)
		if err != nil {
			routeErr = err
			break
		}
		// Baseline unauthenticated GET.
		baseResp, err := client.Do(ctx, http.MethodGet, u, nil, "")
		if err != nil {
			routeErr = fmt.Errorf("baseline GET %s failed: %w", u, err)
			break
		}
		if len(bypassed) == 0 {
			evidenceURL = u
			evidenceMethod = http.MethodGet
			evidenceHeaders = map[string]string{AuditHeaderName: client.AuditHeaderValue()}
			evidenceStatus = baseResp.StatusCode
		}

		// Only test bypass if baseline GET was actually rejected (401/403/405).
		if baseResp.StatusCode != http.StatusUnauthorized && baseResp.StatusCode != http.StatusForbidden && baseResp.StatusCode != http.StatusMethodNotAllowed {
			continue
		}

		// Test X-HTTP-Method-Override: GET.
		ovResp, err := client.Do(ctx, http.MethodGet, u, map[string]string{"X-HTTP-Method-Override": "GET"}, "")
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				routeErr = err
				break
			}
		} else if ovResp.StatusCode == http.StatusOK {
			if len(bypassed) == 0 {
				evidenceURL = u
				evidenceMethod = http.MethodGet
				evidenceHeaders = map[string]string{
					AuditHeaderName:          client.AuditHeaderValue(),
					"X-HTTP-Method-Override": "GET",
				}
				evidenceStatus = ovResp.StatusCode
			}
			bypassed = append(bypassed, fmt.Sprintf("%s (X-HTTP-Method-Override)", r))
		}

		// Test HEAD vs GET.
		headResp, err := client.Do(ctx, http.MethodHead, u, nil, "")
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				routeErr = err
				break
			}
		} else if headResp.StatusCode == http.StatusOK {
			if len(bypassed) == 0 {
				evidenceURL = u
				evidenceMethod = http.MethodHead
				evidenceHeaders = map[string]string{AuditHeaderName: client.AuditHeaderValue()}
				evidenceStatus = headResp.StatusCode
			}
			bypassed = append(bypassed, fmt.Sprintf("%s (HEAD)", r))
		}
	}

	if len(bypassed) == 0 && routeErr != nil {
		return finishRouteCheck(res, routeErr)
	}
	if evidenceURL != "" {
		res.EvidenceRedacted = Evidence{
			Curl: BuildCurl(evidenceMethod, evidenceURL, evidenceHeaders, ""),
			ResponseMeta: map[string]any{
				"status_code": evidenceStatus,
			},
		}
	}

	if len(bypassed) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Read-only verb/header bypass returned 200 on: %s.", strings.Join(bypassed, ", "))
		return finishRouteCheck(res, routeErr)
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

	routes := effectiveAPIRoutes(cfg, target)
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
			if corsRes.Status == StatusFail {
				return corsRes, ErrRateLimitedAbort
			}
			return res, ErrRateLimitedAbort
		}
		if len(issues) > 0 {
			issues = append(issues, fmt.Sprintf("header check skipped (%v)", err))
			res.Status = StatusFail
			res.Summary = strings.Join(issues, "; ")
			res.EvidenceRedacted = corsRes.EvidenceRedacted
			return res, nil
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
func checkAPIErrorLeakage(ctx context.Context, client *SafeClient, target *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "api.error_leakage",
		Title:    "Malformed parameters do not leak stack traces or internal details",
		Severity: SeverityMedium,
	}

	routes := effectiveAPIRoutes(cfg, target)
	baseURLStr, err := client.ResolvePath(routes[0])
	if err != nil {
		res.Status = StatusError
		res.Summary = err.Error()
		return res, nil
	}
	parsedU, err := url.Parse(baseURLStr)
	if err != nil {
		res.Status = StatusError
		res.Summary = err.Error()
		return res, nil
	}
	q := parsedU.Query()
	q.Set("id", "not-a-valid-uuid-0000")
	parsedU.RawQuery = q.Encode()
	u := parsedU.String()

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

	redactor := NewRedactor(cfg.TokenA, cfg.TokenB)
	res.EvidenceRedacted = Evidence{
		Curl: BuildCurl(http.MethodGet, u, map[string]string{AuditHeaderName: client.AuditHeaderValue()}, tokenEnv),
		ResponseMeta: map[string]any{
			"status_code": resp.StatusCode,
		},
		Snippet: truncateSnippet([]byte(redactor.RedactString(bodyStr)), 256),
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

	routes := cfg.ObjectRoutes
	if len(routes) == 0 {
		res.Status = StatusSkipped
		res.Severity = SeverityInfo
		res.Summary = "No object routes declared with -object-route."
		return res, nil
	}

	if cfg.TokenA == "" || cfg.TokenB == "" {
		res.Status = StatusSkipped
		res.Severity = SeverityInfo
		res.Summary = fmt.Sprintf("Skipped: set both %s and %s env vars to enable cross-account read verification.", EnvProbeTokenA, EnvProbeTokenB)
		return res, nil
	}

	var flagged []string
	var truncatedMatch []string
	baselineEstablished := false
	var lastURL string
	var lastMeta map[string]any
	var routeErr error

	for _, r := range routes {
		u, err := client.ResolvePath(r)
		if err != nil {
			routeErr = err
			break
		}
		respA, err := client.Do(ctx, http.MethodGet, u, nil, cfg.TokenA)
		if err != nil {
			routeErr = fmt.Errorf("Token A GET %s failed: %w", u, err)
			break
		}
		respB, err := client.Do(ctx, http.MethodGet, u, nil, cfg.TokenB)
		if err != nil {
			routeErr = fmt.Errorf("Token B GET %s failed: %w", u, err)
			break
		}

		hashA := sha256Hex(respA.Body)
		hashB := sha256Hex(respB.Body)
		match := respA.StatusCode == http.StatusOK && respB.StatusCode == http.StatusOK && hashA == hashB && len(respA.Body) > 0
		finding := match && !respA.BodyTruncated && !respB.BodyTruncated
		if finding || len(flagged) == 0 {
			lastURL = u
			lastMeta = map[string]any{
				"token_a_status":    respA.StatusCode,
				"token_b_status":    respB.StatusCode,
				"token_a_sha256":    hashA,
				"token_b_sha256":    hashB,
				"token_a_truncated": respA.BodyTruncated,
				"token_b_truncated": respB.BodyTruncated,
			}
		}

		if respA.StatusCode == http.StatusOK {
			baselineEstablished = true
		}

		if finding {
			flagged = append(flagged, r)
		} else if match {
			truncatedMatch = append(truncatedMatch, r)
		}
	}

	if len(flagged) == 0 && routeErr != nil {
		return finishRouteCheck(res, routeErr)
	}
	res.EvidenceRedacted = Evidence{
		Curl:         BuildCurl(http.MethodGet, lastURL, map[string]string{AuditHeaderName: client.AuditHeaderValue()}, EnvProbeTokenB),
		ResponseMeta: lastMeta,
	}

	if len(flagged) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Token B received identical 200 response body as Token A on object route(s): %s.", strings.Join(flagged, ", "))
		return finishRouteCheck(res, routeErr)
	}
	if len(truncatedMatch) > 0 {
		res.Status = StatusUnverified
		res.Severity = SeverityInfo
		res.Summary = fmt.Sprintf("Responses exceeded max body size on %s; prefix hashes matched but full comparison was truncated.", strings.Join(truncatedMatch, ", "))
		return res, nil
	}
	if !baselineEstablished {
		res.Status = StatusUnverified
		res.Severity = SeverityInfo
		res.Summary = "Token A did not receive 200 OK on any object route; no authorized baseline established."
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
