package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/sumeetgp/spidercob-gateway/internal/probe"
)

// runProbe implements the "spidercob probe" subcommand: safe, read-only,
// non-destructive Host and Web API security posture checks with redacted
// JSON report v1 output.
func runProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	target := fs.String("target", "", "target base URL to probe, e.g. https://example.com (required)")
	targetType := fs.String("type", string(probe.TargetTypeHost), "target type: host or web_api")
	env := fs.String("env", string(probe.EnvProd), "target environment: prod (max 2 rps) or staging (max 10 rps)")
	rateLimit := fs.Float64("rate-limit", probe.DefaultMaxRPS, "max requests per second (capped at 2 for prod, 10 for staging)")
	concurrency := fs.Int("concurrency", probe.DefaultConcurrency, "request concurrency (default 1, sequential)")
	timeout := fs.Duration("timeout", probe.DefaultRequestTimeout, "per-request timeout")
	maxDuration := fs.Duration("max-duration", probe.DefaultMaxRunDuration, "maximum total probe run duration")
	maxBodyBytes := fs.Int64("max-body-bytes", probe.DefaultMaxBodyBytes, "maximum response body bytes to read per request")
	allowPrivateIP := fs.Bool("allow-private-ip", false, "allow probing private/link-local/metadata IPs")
	local := fs.Bool("local", false, "allow probing loopback (127.0.0.1/localhost/::1) for local dev testing; tags report local_unverified")
	runID := fs.String("run-id", "", "optional run ID for X-SpiderCob-Probe audit header (auto-generated if omitted)")
	outPath := fs.String("out", "", "optional file path to write JSON report (defaults to stdout)")
	insecureSkipVerify := fs.Bool("insecure-skip-verify", false, "skip TLS verification on HTTP checks (TLS certificate check still reports chain errors)")

	var routes multiFlag
	fs.Var(&routes, "route", "allowlisted read-only relative route for web_api checks (repeatable)")
	var objectRoutes multiFlag
	fs.Var(&objectRoutes, "object-route", "allowlisted read-only relative object route for opt-in cross-account read check (repeatable)")

	_ = fs.Parse(args)

	if *target == "" {
		fatalProbe("probe: -target is required")
	}

	tokenA := os.Getenv(probe.EnvProbeTokenA)
	tokenB := os.Getenv(probe.EnvProbeTokenB)

	cfg := probe.Config{
		TargetURL:          *target,
		TargetType:         probe.TargetType(*targetType),
		Environment:        probe.Environment(*env),
		MaxRPS:             *rateLimit,
		Concurrency:        *concurrency,
		RequestTimeout:     *timeout,
		MaxRunDuration:     *maxDuration,
		MaxBodyBytes:       *maxBodyBytes,
		AllowPrivateIP:     *allowPrivateIP,
		Local:              *local,
		Routes:             routes,
		ObjectRoutes:       objectRoutes,
		RunID:              *runID,
		TokenA:             tokenA,
		TokenB:             tokenB,
		InsecureSkipVerify: *insecureSkipVerify,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	report, err := probe.Run(ctx, cfg)
	if err != nil {
		fatalProbe(fmt.Sprintf("probe: %v", err))
	}

	redactor := probe.NewRedactor(tokenA, tokenB)
	outBytes, err := redactor.MarshalRedactedJSON(report)
	if err != nil {
		fatalProbe(fmt.Sprintf("probe: marshaling report: %v", err))
	}
	outBytes = append(outBytes, '\n')

	if *outPath != "" {
		if err := os.WriteFile(*outPath, outBytes, 0o600); err != nil {
			fatalProbe(fmt.Sprintf("probe: writing report to %s: %v", *outPath, err))
		}
		return
	}

	if _, err := os.Stdout.Write(outBytes); err != nil {
		fatalProbe(fmt.Sprintf("probe: writing report to stdout: %v", err))
	}
}

func fatalProbe(msg string) {
	_, _ = fmt.Fprintln(os.Stderr, msg)
	os.Exit(2)
}
