package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// ProbeResponse is a bounded, read-only HTTP response captured by SafeClient.
type ProbeResponse struct {
	StatusCode    int
	Header        http.Header
	Body          []byte
	BodyTruncated bool
	TLSState      *tls.ConnectionState
	Duration      time.Duration
	FinalURL      string
}

// SafeClient enforces all Section 3 production safety controls on every
// outbound HTTP request.
type SafeClient struct {
	target         *ResolvedTarget
	runID          string
	auditHeaderVal string
	httpClient     *http.Client
	limiter        *rate.Limiter
	requestTimeout time.Duration
	maxBodyBytes   int64
	reachedTarget  atomic.Bool
	tlsFailed      atomic.Bool

	mu                   sync.Mutex
	consecutiveRateLimit int
}

func NewSafeClient(target *ResolvedTarget, cfg Config) *SafeClient {
	dialer := &net.Dialer{
		Timeout:   cfg.RequestTimeout,
		KeepAlive: 30 * time.Second,
	}

	pinnedAddr := net.JoinHostPort(target.PinnedIP.String(), target.Port)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, pinnedAddr)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         target.Hostname,
			InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // controlled by explicit CLI flag; TLS check inspects cert separately
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   cfg.RequestTimeout,
		ResponseHeaderTimeout: cfg.RequestTimeout,
		DisableCompression:    false,
	}

	httpClient := &http.Client{
		Transport: transport,
		// Never follow redirects across hosts or schemes (nor any 3xx), so checks
		// can inspect redirect responses directly without SSRF or scope escape.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	rps := cfg.MaxRPS
	if rps <= 0 {
		rps = DefaultMaxRPS
	}

	return &SafeClient{
		target:         target,
		runID:          cfg.RunID,
		auditHeaderVal: fmt.Sprintf("safe-mode; run=%s", cfg.RunID),
		httpClient:     httpClient,
		limiter:        rate.NewLimiter(rate.Limit(rps), 1),
		requestTimeout: cfg.RequestTimeout,
		maxBodyBytes:   cfg.MaxBodyBytes,
	}
}

func (c *SafeClient) AuditHeaderValue() string {
	return c.auditHeaderVal
}

func (c *SafeClient) Close() {
	if tr, ok := c.httpClient.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func isAllowedReadOnlyMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// ResolvePath joins a relative route path onto the pinned target base URL,
// rejecting any path that attempts to change scheme or host.
func (c *SafeClient) ResolvePath(route string) (string, error) {
	if route == "" || route == "/" {
		return c.target.URL.String(), nil
	}
	ref, err := url.Parse(route)
	if err != nil {
		return "", fmt.Errorf("invalid route %q: %w", route, err)
	}
	if ref.IsAbs() || ref.Host != "" {
		return "", fmt.Errorf("route %q must be a relative path on the registered target", route)
	}
	base := *c.target.URL
	if !strings.HasPrefix(ref.Path, "/") {
		ref.Path = "/" + ref.Path
	}
	base.Path = ref.Path
	base.RawQuery = ref.RawQuery
	base.Fragment = ""
	return base.String(), nil
}

// Do executes a single safe, rate-limited, read-only HTTP request against the
// pinned target.
func (c *SafeClient) Do(ctx context.Context, method, rawURL string, extraHeaders map[string]string, bearerToken string) (*ProbeResponse, error) {
	method = strings.ToUpper(method)
	if !isAllowedReadOnlyMethod(method) {
		return nil, fmt.Errorf("method %q blocked: only read-only GET, HEAD, OPTIONS are allowed", method)
	}
	return c.doRequest(ctx, method, rawURL, nil, extraHeaders, bearerToken)
}

// DoJSON executes a bounded JSON POST request against the pinned target,
// strictly for read-only MCP JSON-RPC (initialize/tools/list) and synthetic
// RAG diagnostic queries. All Section 3 safety guardrails apply.
func (c *SafeClient) DoJSON(ctx context.Context, rawURL string, body []byte, extraHeaders map[string]string, bearerToken string) (*ProbeResponse, error) {
	hdrs := make(map[string]string, len(extraHeaders)+1)
	hdrs["Content-Type"] = "application/json"
	for k, v := range extraHeaders {
		hdrs[k] = v
	}
	return c.doRequest(ctx, http.MethodPost, rawURL, body, hdrs, bearerToken)
}

func (c *SafeClient) doRequest(ctx context.Context, method, rawURL string, body []byte, extraHeaders map[string]string, bearerToken string) (*ProbeResponse, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid request URL %q: %w", rawURL, err)
	}
	if !strings.EqualFold(parsed.Scheme, c.target.URL.Scheme) || !strings.EqualFold(parsed.Host, c.target.URL.Host) {
		return nil, fmt.Errorf("request URL %q escapes registered target %q", rawURL, c.target.URL.String())
	}

	if err := c.limiter.Wait(ctx); err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()

	if parsed.Scheme == "https" {
		reqCtx = httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
			TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
				if err != nil {
					c.tlsFailed.Store(true)
				}
			},
		})
	}
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set(AuditHeaderName, c.auditHeaderVal)
	req.Header.Set("User-Agent", "spidercob-probe/1.0")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if bearerToken != "" {
		if parsed.Scheme != "https" && !c.target.IsLoopback {
			return nil, fmt.Errorf("refusing to send bearer token over plaintext %s to non-loopback target %q", parsed.Scheme, parsed.Host)
		}
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	dur := time.Since(start)
	if err != nil {
		return nil, err
	}
	c.reachedTarget.Store(true)
	defer func() { _ = resp.Body.Close() }()

	if err := c.recordStatus(resp.StatusCode); err != nil {
		return &ProbeResponse{
			StatusCode: resp.StatusCode,
			Header:     resp.Header.Clone(),
			TLSState:   resp.TLS,
			Duration:   dur,
			FinalURL:   rawURL,
		}, err
	}

	limit := c.maxBodyBytes
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if readErr != nil {
		return nil, readErr
	}
	truncated := false
	if int64(len(body)) > limit {
		body = body[:limit]
		truncated = true
	}

	out := &ProbeResponse{
		StatusCode:    resp.StatusCode,
		Header:        resp.Header.Clone(),
		Body:          body,
		BodyTruncated: truncated,
		TLSState:      resp.TLS,
		Duration:      dur,
		FinalURL:      rawURL,
	}
	return out, nil
}

func (c *SafeClient) recordStatus(code int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable {
		c.consecutiveRateLimit++
		if c.consecutiveRateLimit >= RateLimitAbortStreak {
			return ErrRateLimitedAbort
		}
		return nil
	}
	c.consecutiveRateLimit = 0
	return nil
}

func truncateSnippet(body []byte, maxLen int) string {
	if len(body) == 0 {
		return ""
	}
	s := strings.TrimSpace(string(body))
	if len(s) > maxLen {
		return s[:maxLen] + "...[truncated]"
	}
	return s
}
