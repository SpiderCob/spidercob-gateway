package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const tlsExpiryWarnDays = 14

type bannerSignature struct {
	id          string
	description string
	pattern     *regexp.Regexp
	severity    Severity
}

// Curated non-destructive version/exposure signatures (passive banner inspection only).
var bannerSignatures = []bannerSignature{
	{
		id:          "server-version-token",
		description: "Server header exposes product version",
		pattern:     regexp.MustCompile(`(?i)\b(apache|nginx|iis|jetty|tomcat|caddy|envoy|gunicorn|uvicorn|werkzeug|openresty|lighttpd)/[0-9]+\.[0-9]+`),
		severity:    SeverityLow,
	},
	{
		id:          "powered-by-version",
		description: "X-Powered-By header exposes runtime/framework",
		pattern:     regexp.MustCompile(`(?i)(php|express|asp\.net|next\.js|django|flask|rails|servlet)`),
		severity:    SeverityLow,
	},
	{
		id:          "debug-error-page",
		description: "Response body contains framework debug error indicators",
		pattern:     regexp.MustCompile(`(?i)(werkzeug debugger|django\.core\.exceptions|traceback \(most recent call last\)|whoops! there was an error|xdebug)`),
		severity:    SeverityMedium,
	},
}

func runHostChecks(ctx context.Context, client *SafeClient, target *ResolvedTarget, cfg Config) ([]CheckResult, error) {
	checks := []func(context.Context, *SafeClient, *ResolvedTarget, Config) (CheckResult, error){
		checkHostTLSCertificate,
		checkHostSecurityHeaders,
		checkHostBannerExposure,
		checkHostCORSMisconfig,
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

// 1. host.tls.certificate
func checkHostTLSCertificate(ctx context.Context, client *SafeClient, target *ResolvedTarget, cfg Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "host.tls.certificate",
		Title:    "TLS certificate validity and minimum protocol version",
		Severity: SeverityHigh,
	}
	if target.URL.Scheme != "https" {
		res.Status = StatusSkipped
		res.Severity = SeverityInfo
		res.Summary = "Target URL uses plain http://; TLS certificate check skipped."
		return res, nil
	}

	dialCtx, cancel := context.WithTimeout(ctx, cfg.RequestTimeout)
	defer cancel()

	pinnedAddr := net.JoinHostPort(target.PinnedIP.String(), target.Port)
	rawConn, err := (&net.Dialer{Timeout: cfg.RequestTimeout}).DialContext(dialCtx, "tcp", pinnedAddr)
	if err != nil {
		res.Status = StatusError
		res.Summary = fmt.Sprintf("TCP dial to %s failed: %v", pinnedAddr, err)
		return res, nil
	}

	// First attempt verified handshake to check chain + hostname validity.
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         target.Hostname,
		InsecureSkipVerify: false,
	})
	handshakeErr := tlsConn.HandshakeContext(dialCtx)
	var state tls.ConnectionState
	if handshakeErr == nil {
		state = tlsConn.ConnectionState()
		_ = tlsConn.Close()
	} else {
		client.tlsFailed.Store(true)
		_ = tlsConn.Close()
		// Probe once more with verification disabled only to collect cert metadata for the failure report.
		rawConn2, err2 := (&net.Dialer{Timeout: cfg.RequestTimeout}).DialContext(dialCtx, "tcp", pinnedAddr)
		if err2 == nil {
			tlsConn2 := tls.Client(rawConn2, &tls.Config{
				ServerName:         target.Hostname,
				InsecureSkipVerify: true, //nolint:gosec // diagnostic metadata collection after verified handshake already failed
			})
			if tlsConn2.HandshakeContext(dialCtx) == nil {
				state = tlsConn2.ConnectionState()
			}
			_ = tlsConn2.Close()
		}
	}

	var issues []string
	if handshakeErr != nil {
		issues = append(issues, fmt.Sprintf("certificate chain/hostname verification failed: %v", handshakeErr))
	}
	if state.Version != 0 && state.Version < tls.VersionTLS12 {
		issues = append(issues, fmt.Sprintf("negotiated protocol %s is below TLS 1.2", tlsVersionString(state.Version)))
	}

	meta := map[string]any{
		"hostname":    target.Hostname,
		"tls_version": tlsVersionString(state.Version),
	}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		now := time.Now()
		daysLeft := int(time.Until(leaf.NotAfter).Hours() / 24)
		meta["subject"] = leaf.Subject.CommonName
		meta["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		meta["days_until_expiry"] = daysLeft

		if now.After(leaf.NotAfter) {
			issues = append(issues, fmt.Sprintf("certificate expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339)))
		} else if daysLeft < tlsExpiryWarnDays {
			issues = append(issues, fmt.Sprintf("certificate expires in %d days (< %d days threshold)", daysLeft, tlsExpiryWarnDays))
			res.Severity = SeverityMedium
		}
	}

	res.EvidenceRedacted = Evidence{
		Curl:         BuildCurl(http.MethodHead, target.URL.String(), map[string]string{AuditHeaderName: client.AuditHeaderValue()}, ""),
		ResponseMeta: meta,
	}

	if len(issues) > 0 {
		res.Status = StatusFail
		res.Summary = strings.Join(issues, "; ")
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = fmt.Sprintf("TLS certificate is valid for %s (%s).", target.Hostname, tlsVersionString(state.Version))
	return res, nil
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "unknown"
	}
}

// 2. host.http.security_headers
func checkHostSecurityHeaders(ctx context.Context, client *SafeClient, target *ResolvedTarget, _ Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "host.http.security_headers",
		Title:    "Baseline HTTP security headers",
		Severity: SeverityMedium,
	}

	resp, err := client.Do(ctx, http.MethodGet, target.URL.String(), nil, "")
	if err != nil {
		if errors.Is(err, ErrRateLimitedAbort) {
			return res, ErrRateLimitedAbort
		}
		res.Status = StatusError
		res.Summary = fmt.Sprintf("GET %s failed: %v", target.URL.String(), err)
		return res, nil
	}

	missing := evaluateSecurityHeaders(resp.Header, target.URL.Scheme == "https")
	res.EvidenceRedacted = Evidence{
		Curl: BuildCurl(http.MethodGet, target.URL.String(), map[string]string{AuditHeaderName: client.AuditHeaderValue()}, ""),
		ResponseMeta: map[string]any{
			"status_code":               resp.StatusCode,
			"strict_transport_security": resp.Header.Get("Strict-Transport-Security"),
			"x_content_type_options":    resp.Header.Get("X-Content-Type-Options"),
			"x_frame_options":           resp.Header.Get("X-Frame-Options"),
			"content_security_policy":   resp.Header.Get("Content-Security-Policy"),
		},
	}

	if len(missing) > 0 {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Missing or weak security headers: %s.", strings.Join(missing, ", "))
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = "All baseline HTTP security headers are present."
	return res, nil
}

func evaluateSecurityHeaders(h http.Header, isHTTPS bool) []string {
	var missing []string
	if isHTTPS && strings.TrimSpace(h.Get("Strict-Transport-Security")) == "" {
		missing = append(missing, "Strict-Transport-Security")
	}
	if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		missing = append(missing, "X-Content-Type-Options: nosniff")
	}
	csp := strings.TrimSpace(h.Get("Content-Security-Policy"))
	xfo := strings.TrimSpace(h.Get("X-Frame-Options"))
	if xfo == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		missing = append(missing, "X-Frame-Options or CSP frame-ancestors")
	}
	if csp == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	return missing
}

// 3. host.http.banner_exposure
func checkHostBannerExposure(ctx context.Context, client *SafeClient, target *ResolvedTarget, _ Config) (CheckResult, error) {
	res := CheckResult{
		CheckID:  "host.http.banner_exposure",
		Title:    "Server/framework banner and debug exposure",
		Severity: SeverityLow,
	}

	resp, err := client.Do(ctx, http.MethodGet, target.URL.String(), nil, "")
	if err != nil {
		if errors.Is(err, ErrRateLimitedAbort) {
			return res, ErrRateLimitedAbort
		}
		res.Status = StatusError
		res.Summary = fmt.Sprintf("GET %s failed: %v", target.URL.String(), err)
		return res, nil
	}

	serverHdr := resp.Header.Get("Server")
	poweredBy := resp.Header.Get("X-Powered-By")
	bodyStr := string(resp.Body)

	var findings []string
	highestSev := SeverityInfo
	for _, sig := range bannerSignatures {
		matched := false
		switch sig.id {
		case "server-version-token":
			matched = sig.pattern.MatchString(serverHdr)
		case "powered-by-version":
			matched = sig.pattern.MatchString(poweredBy)
		case "debug-error-page":
			matched = sig.pattern.MatchString(bodyStr)
		}
		if matched {
			findings = append(findings, fmt.Sprintf("%s (%s)", sig.description, sig.id))
			if sig.severity == SeverityMedium || highestSev == SeverityInfo {
				highestSev = sig.severity
			}
		}
	}

	res.EvidenceRedacted = Evidence{
		Curl: BuildCurl(http.MethodGet, target.URL.String(), map[string]string{AuditHeaderName: client.AuditHeaderValue()}, ""),
		ResponseMeta: map[string]any{
			"status_code":  resp.StatusCode,
			"server":       serverHdr,
			"x_powered_by": poweredBy,
		},
	}

	if len(findings) > 0 {
		res.Status = StatusFail
		res.Severity = highestSev
		res.Summary = strings.Join(findings, "; ")
		return res, nil
	}
	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = "No verbose server/framework version banners or debug indicators detected."
	return res, nil
}

// 4. host.http.cors_misconfig
func checkHostCORSMisconfig(ctx context.Context, client *SafeClient, target *ResolvedTarget, _ Config) (CheckResult, error) {
	return runCORSMisconfigCheck(ctx, client, target.URL.String(), "host.http.cors_misconfig", "CORS arbitrary origin reflection with credentials")
}

func runCORSMisconfigCheck(ctx context.Context, client *SafeClient, urlStr, checkID, title string) (CheckResult, error) {
	res := CheckResult{
		CheckID:  checkID,
		Title:    title,
		Severity: SeverityHigh,
	}

	headers := map[string]string{
		"Origin":                        SyntheticOrigin,
		"Access-Control-Request-Method": "GET",
	}
	resp, err := client.Do(ctx, http.MethodOptions, urlStr, headers, "")
	if err != nil {
		if errors.Is(err, ErrRateLimitedAbort) {
			return res, ErrRateLimitedAbort
		}
		// Fallback to GET with Origin if OPTIONS is not supported at transport level.
		resp, err = client.Do(ctx, http.MethodGet, urlStr, map[string]string{"Origin": SyntheticOrigin}, "")
		if err != nil {
			if errors.Is(err, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
			res.Status = StatusError
			res.Summary = fmt.Sprintf("CORS probe failed: %v", err)
			return res, nil
		}
	}

	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials"))
	unsafe := (strings.EqualFold(acao, SyntheticOrigin) || acao == "*") && strings.EqualFold(acac, "true")

	// Always also check a benign GET with Origin unless OPTIONS already failed,
	// so a safe preflight response cannot mask an unsafe GET CORS policy.
	if !unsafe {
		getResp, getErr := client.Do(ctx, http.MethodGet, urlStr, map[string]string{"Origin": SyntheticOrigin}, "")
		if getErr != nil {
			if errors.Is(getErr, ErrRateLimitedAbort) {
				return res, ErrRateLimitedAbort
			}
		} else {
			getACAO := strings.TrimSpace(getResp.Header.Get("Access-Control-Allow-Origin"))
			getACAC := strings.TrimSpace(getResp.Header.Get("Access-Control-Allow-Credentials"))
			if (strings.EqualFold(getACAO, SyntheticOrigin) || getACAO == "*") && strings.EqualFold(getACAC, "true") {
				resp = getResp
				acao = getACAO
				acac = getACAC
				unsafe = true
			}
		}
	}

	curlHeaders := map[string]string{
		AuditHeaderName: client.AuditHeaderValue(),
		"Origin":        SyntheticOrigin,
	}
	res.EvidenceRedacted = Evidence{
		Curl: BuildCurl(http.MethodGet, urlStr, curlHeaders, ""),
		ResponseMeta: map[string]any{
			"status_code":                      resp.StatusCode,
			"access_control_allow_origin":      acao,
			"access_control_allow_credentials": acac,
		},
	}

	if unsafe {
		res.Status = StatusFail
		res.Summary = fmt.Sprintf("Arbitrary origin %q reflected/allowed (%q) with Access-Control-Allow-Credentials: true.", SyntheticOrigin, acao)
		return res, nil
	}

	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = "No arbitrary CORS origin reflection with credentials detected."
	return res, nil
}
