package probe

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type checkTransport func(*http.Request) (*http.Response, error)

func (f checkTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRouteFindingsSurviveLaterErrors(t *testing.T) {
	checks := []struct {
		name  string
		run   func(context.Context, *SafeClient, *ResolvedTarget, Config) (CheckResult, error)
		first []int
	}{
		{"unauthenticated access", checkAPIUnauthenticatedAccess, []int{200}},
		{"method override", checkAPIMethodOverride, []int{401, 200, 401}},
		{"cross-account read", checkAPICrossAccountRead, []int{200, 200}},
	}
	for _, check := range checks {
		for _, wantAbort := range []bool{false, true} {
			name := "request error"
			if wantAbort {
				name = "rate limit"
			}
			t.Run(check.name+"/"+name, func(t *testing.T) {
				cfg, err := NormalizeConfig(Config{
					TargetURL:    "http://127.0.0.1",
					Routes:       []string{"/first", "/later", "/limited-2", "/limited-3"},
					ObjectRoutes: []string{"/first", "/later", "/limited-2", "/limited-3"},
					TokenA:       "fixture-a", TokenB: "fixture-b", MaxRPS: 10, Environment: EnvStaging,
				})
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				target, err := ValidateAndResolveTarget(ctx, cfg.TargetURL, false, true)
				if err != nil {
					t.Fatal(err)
				}
				client := NewSafeClient(target, cfg)
				first := check.first
				client.httpClient.Transport = checkTransport(func(req *http.Request) (*http.Response, error) {
					status := http.StatusTooManyRequests
					if req.URL.Path == "/first" {
						if len(first) == 0 {
							t.Fatal("unexpected request to /first")
						}
						status, first = first[0], first[1:]
					} else if !wantAbort {
						return nil, errors.New("fixture request error")
					}
					return &http.Response{
						StatusCode: status,
						Body:       io.NopCloser(strings.NewReader(`{"fixture": true}`)),
					}, nil
				})
				result, err := check.run(ctx, client, target, cfg)
				if (err != nil) != wantAbort || (wantAbort && !errors.Is(err, ErrRateLimitedAbort)) {
					t.Fatalf("error = %v, want rate limit abort: %v", err, wantAbort)
				}
				if result.Status != StatusFail || result.Severity != SeverityHigh ||
					!strings.Contains(result.Summary, "/first") || !strings.Contains(result.EvidenceRedacted.Curl, "/first") {
					t.Errorf("result lost earlier finding: %+v", result)
				}
			})
		}
	}
}

func TestRateLimitRunRetainsFinding(t *testing.T) {
	cfg, err := NormalizeConfig(Config{
		TargetURL: "http://127.0.0.1",
		Routes:    []string{"/first", "/limited-1", "/limited-2", "/limited-3"},
		MaxRPS:    10, Environment: EnvStaging,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	target, err := ValidateAndResolveTarget(ctx, cfg.TargetURL, false, true)
	if err != nil {
		t.Fatal(err)
	}
	client := NewSafeClient(target, cfg)
	client.httpClient.Transport = checkTransport(func(req *http.Request) (*http.Response, error) {
		status := http.StatusTooManyRequests
		if req.URL.Path == "/first" {
			status = http.StatusOK
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"fixture": true}`))}, nil
	})
	results, err := runWebAPIChecks(ctx, client, target, cfg)
	if !errors.Is(err, ErrRateLimitedAbort) {
		t.Fatalf("error = %v, want rate limit abort", err)
	}
	if len(results) != 1 || results[0].Status != StatusFail {
		t.Fatalf("results = %+v, want the failing check", results)
	}
	if code := (&Report{Results: results}).ExitCode(DefaultFailOn); code != ExitFindings {
		t.Errorf("exit code = %d, want %d", code, ExitFindings)
	}
}

func TestCORSFindingSurvivesRateLimit(t *testing.T) {
	cfg, err := NormalizeConfig(Config{TargetURL: "http://127.0.0.1", MaxRPS: 10, Environment: EnvStaging})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	target, err := ValidateAndResolveTarget(ctx, cfg.TargetURL, false, true)
	if err != nil {
		t.Fatal(err)
	}
	client := NewSafeClient(target, cfg)
	client.consecutiveRateLimit = 1
	client.httpClient.Transport = checkTransport(func(_ *http.Request) (*http.Response, error) {
		header := make(http.Header)
		header.Set("Access-Control-Allow-Origin", SyntheticOrigin)
		header.Set("Access-Control-Allow-Credentials", "true")
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: header, Body: http.NoBody}, nil
	})
	result, err := checkAPICORSAndHeaders(ctx, client, target, cfg)
	if !errors.Is(err, ErrRateLimitedAbort) || result.Status != StatusFail ||
		result.Severity != SeverityHigh || !strings.Contains(result.Summary, "Access-Control-Allow-Credentials") {
		t.Errorf("result = %+v, err = %v; want a CORS finding and rate limit abort", result, err)
	}
}
