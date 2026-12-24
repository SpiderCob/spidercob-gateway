package probe

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// NormalizeConfig applies Section 3 non-negotiable safety defaults and caps.
func NormalizeConfig(cfg Config) (Config, error) {
	if cfg.TargetURL == "" {
		return cfg, errors.New("target URL is required")
	}
	if cfg.TargetType == "" {
		cfg.TargetType = TargetTypeHost
	}
	switch cfg.TargetType {
	case TargetTypeHost, TargetTypeWebAPI, TargetTypeMCPServer, TargetTypeRAGEndpoint:
	default:
		return cfg, fmt.Errorf("unsupported target type %q: expected host, web_api, mcp_server, or rag_endpoint", cfg.TargetType)
	}
	for _, group := range []struct {
		flag   string
		routes []string
	}{{"-route", cfg.Routes}, {"-object-route", cfg.ObjectRoutes}} {
		for _, route := range group.routes {
			if strings.TrimSpace(route) == "" {
				return cfg, fmt.Errorf("%s must not be blank", group.flag)
			}
		}
	}
	if cfg.Environment == "" {
		cfg.Environment = EnvProd
	}
	if cfg.Environment != EnvProd && cfg.Environment != EnvStaging {
		return cfg, fmt.Errorf("unsupported environment %q: expected prod or staging", cfg.Environment)
	}
	if cfg.Profile == "" {
		if cfg.Environment == EnvProd {
			cfg.Profile = "strict_prod"
		} else {
			cfg.Profile = "safe_default"
		}
	}

	if cfg.MaxRPS <= 0 {
		cfg.MaxRPS = DefaultMaxRPS
	}
	if cfg.Environment == EnvProd && cfg.MaxRPS > ProdMaxRPSCap {
		cfg.MaxRPS = ProdMaxRPSCap
	}
	if cfg.Environment == EnvStaging && cfg.MaxRPS > StagingMaxRPSCap {
		cfg.MaxRPS = StagingMaxRPSCap
	}

	if cfg.Concurrency <= 0 {
		cfg.Concurrency = DefaultConcurrency
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.MaxRunDuration <= 0 {
		cfg.MaxRunDuration = DefaultMaxRunDuration
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.RunID == "" {
		cfg.RunID = generateRunID()
	} else if strings.IndexFunc(cfg.RunID, unicode.IsControl) != -1 {
		return cfg, errors.New("-run-id must not contain control characters")
	}
	return cfg, nil
}

// Run executes a full safe probe run against cfg.TargetURL and returns a
// redacted JSON Report v1.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	cfg, err := NormalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.MaxRunDuration)
	defer cancel()

	report := &Report{
		SchemaVersion:  SchemaVersion,
		RunID:          cfg.RunID,
		TargetURL:      strings.TrimSpace(cfg.TargetURL),
		TargetType:     cfg.TargetType,
		Environment:    cfg.Environment,
		Profile:        cfg.Profile,
		ProfileVersion: ProfileVersion,
		Status:         RunStatusCompleted,
		RateLimitRPS:   cfg.MaxRPS,
		Concurrency:    cfg.Concurrency,
		StartedAt:      time.Now().UTC(),
		Results:        []CheckResult{},
	}
	defer func() {
		report.CompletedAt = time.Now().UTC()
		finalizeReport(report, cfg)
	}()

	target, err := ValidateAndResolveTarget(runCtx, cfg.TargetURL, cfg.AllowPrivateIP, cfg.Local)
	if err != nil {
		if errors.Is(err, errTargetUnreachable) {
			report.Status = RunStatusFailed
			report.runExitCode = ExitUnreachable
			return report, nil
		}
		return nil, err
	}
	report.TargetURL = target.URL.String()
	report.LocalUnverified = cfg.Local && target.IsLoopback

	client := NewSafeClient(target, cfg)
	defer client.Close()

	// Preflight request before running checks.
	if _, err := client.Do(runCtx, http.MethodGet, target.URL.String(), nil, ""); errors.Is(err, ErrRateLimitedAbort) {
		report.Status = RunStatusAbortedRateLimited
		return report, nil
	}

	var results []CheckResult
	switch cfg.TargetType {
	case TargetTypeHost:
		results, err = runHostChecks(runCtx, client, target, cfg)
	case TargetTypeWebAPI:
		results, err = runWebAPIChecks(runCtx, client, target, cfg)
	case TargetTypeMCPServer:
		results, err = runMCPChecks(runCtx, client, target, cfg)
	case TargetTypeRAGEndpoint:
		results, err = runRAGChecks(runCtx, client, target, cfg)
	}

	report.Results = results
	switch {
	case client.tlsFailed.Load():
		report.Status = RunStatusFailed
		report.runExitCode = ExitBadTLS
	case errors.Is(err, ErrRateLimitedAbort):
		report.Status = RunStatusAbortedRateLimited
	case !client.reachedTarget.Load():
		report.Status = RunStatusFailed
		report.runExitCode = ExitUnreachable
	case err != nil || runCtx.Err() != nil:
		report.Status = RunStatusFailed
		report.runExitCode = ExitError
	}

	return report, nil
}

func finalizeReport(rep *Report, cfg Config) {
	var counts SummaryCounts
	for _, r := range rep.Results {
		switch r.Status {
		case StatusPass:
			counts.Pass++
		case StatusFail:
			counts.Fail++
		case StatusUnverified:
			counts.Unverified++
		case StatusSkipped:
			counts.Skipped++
		case StatusError:
			counts.Error++
		}
	}
	rep.SummaryCounts = counts
	NewRedactor(cfg.TokenA, cfg.TokenB).RedactReport(rep)
}
