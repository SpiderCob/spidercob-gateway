package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// PortalClient handles authenticated run authorization and redacted report v1
// upload against the SpiderCob Portal (/api/v1/prove/*).
type PortalClient struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	IsLoopback bool
}

// AuthorizeRunResponse is returned by POST /api/v1/prove/targets/{id}/runs.
type AuthorizeRunResponse struct {
	RunID            string  `json:"run_id"`
	TargetURL        string  `json:"target_url,omitempty"`
	UploadToken      string  `json:"upload_token,omitempty"`
	RateLimitRPS     float64 `json:"rate_limit_rps,omitempty"`
	Concurrency      int     `json:"concurrency,omitempty"`
	BaselineToolHash string  `json:"baseline_tool_hash,omitempty"`
}

// NewPortalClient validates the portal URL and returns a safe, no-redirect
// HTTP client for portal ingestion. Plaintext HTTP is only allowed for loopback
// development servers.
func NewPortalClient(rawURL, token string, timeout time.Duration) (*PortalClient, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, errors.New("portal URL is required for --upload (set -portal-url or SPIDERCOB_PORTAL_URL)")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("portal auth token is required for --upload (set %s or %s)", EnvPortalAPIKey, EnvPortalToken)
	}
	parsed, err := url.Parse(strings.TrimRight(rawURL, "/"))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid portal URL %q", rawURL)
	}
	host := parsed.Hostname()
	loopback := isLoopbackHost(host)
	if parsed.Scheme != "https" && !loopback {
		return nil, fmt.Errorf("refusing to send portal token over plaintext %s to non-loopback host %q", parsed.Scheme, host)
	}
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	return &PortalClient{
		BaseURL:    parsed.String(),
		Token:      token,
		IsLoopback: loopback,
		HTTPClient: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// AuthorizeRun calls POST /api/v1/prove/targets/{targetID}/runs to obtain an
// authorized run_id (and optional single-run upload grant). Returns an error if
// the portal returns 403 (target unverified or expired).
func (p *PortalClient) AuthorizeRun(ctx context.Context, targetID, targetURL, clientRunID, profile string) (*AuthorizeRunResponse, error) {
	if strings.TrimSpace(targetID) == "" {
		return nil, errors.New("-target-id is required to authorize a portal probe run")
	}
	endpoint := fmt.Sprintf("%s/api/v1/prove/targets/%s/runs", p.BaseURL, url.PathEscape(targetID))
	payload := map[string]any{
		"executor":      "cli",
		"target_url":    targetURL,
		"client_run_id": clientRunID,
		"profile":       profile,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("User-Agent", "spidercob-probe/1.0")

	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("portal authorize run request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("portal refused run authorization (HTTP 403): target %q is unverified or verification expired", targetID)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("portal authorize run failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var out AuthorizeRunResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("decode portal authorize response: %w", err)
	}
	if out.RunID == "" {
		return nil, errors.New("portal authorize response missing run_id")
	}
	return &out, nil
}

// UploadReport uploads an already-redacted JSON report v1 to
// PUT /api/v1/prove/runs/{runID}/report.
func (p *PortalClient) UploadReport(ctx context.Context, runID string, redactedReportJSON []byte, uploadToken string) error {
	if strings.TrimSpace(runID) == "" {
		return errors.New("run_id is required to upload probe report")
	}
	endpoint := fmt.Sprintf("%s/api/v1/prove/runs/%s/report", p.BaseURL, url.PathEscape(runID))

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(redactedReportJSON))
	if err != nil {
		return err
	}
	tok := p.Token
	if uploadToken != "" {
		tok = uploadToken
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("User-Agent", "spidercob-probe/1.0")

	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("portal report upload failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("portal report upload failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}
