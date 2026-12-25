package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/SpiderCob/spidercob-gateway/internal/probe"
)

// runProbe implements the "spidercob probe" subcommand: safe, read-only,
// non-destructive Host, Web API, MCP, and RAG/LLM security posture checks
// with redacted JSON report v1 output and optional Portal upload.
func runProbe(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	target := fs.String("target", "", "target base URL to probe, e.g. https://example.com (required)")
	targetType := fs.String("type", string(probe.TargetTypeHost), "target type: host, web_api, mcp_server, or rag_endpoint")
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
	failOn := fs.String("fail-on", string(probe.DefaultFailOn), "exit 1 on findings at or above this severity: info, low, medium, high, critical, or none")
	insecureSkipVerify := fs.Bool("insecure-skip-verify", false, "skip TLS verification on HTTP checks (TLS certificate check still reports chain errors)")
	baselineToolHash := fs.String("baseline-tool-hash", "", "approved canonical tool set SHA-256 hash for mcp_server schema drift check")
	canary := fs.String("canary", "", "synthetic canary marker for rag_endpoint indirect-injection check")
	upload := fs.Bool("upload", false, "authorize run and upload redacted report v1 to SpiderCob Portal")
	portalURL := fs.String("portal-url", "", "SpiderCob Portal base URL for --upload (defaults to SPIDERCOB_PORTAL_URL)")
	targetID := fs.String("target-id", "", "registered Portal target ID for --upload run authorization")

	var routes multiFlag
	fs.Var(&routes, "route", "allowlisted read-only relative route for web_api checks (repeatable)")
	var objectRoutes multiFlag
	fs.Var(&objectRoutes, "object-route", "allowlisted read-only relative object route for opt-in cross-account read check (repeatable)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage of probe:")
		fs.PrintDefaults()
		fmt.Fprintf(fs.Output(), "\nRate-limited runs keep the partial JSON report and exit %d regardless of --fail-on.\n", probe.ExitIncomplete)
	}

	_ = fs.Parse(args)

	if *target == "" {
		fatalProbe("probe: -target is required")
	}
	threshold, err := probe.ParseFailOn(*failOn)
	if err != nil {
		fatalProbe(fmt.Sprintf("probe: %v", err))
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
		BaselineToolHash:   *baselineToolHash,
		Canary:             *canary,
		InsecureSkipVerify: *insecureSkipVerify,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var portalClient *probe.PortalClient
	var uploadToken string
	if *upload {
		pURL := *portalURL
		if pURL == "" {
			pURL = os.Getenv(probe.EnvPortalURL)
		}
		pToken := os.Getenv(probe.EnvPortalAPIKey)
		if pToken == "" {
			pToken = os.Getenv(probe.EnvPortalToken)
		}
		var err error
		portalClient, err = probe.NewPortalClient(pURL, pToken, *timeout)
		if err != nil {
			fatalProbe(fmt.Sprintf("probe: %v", err))
		}
		if *local && !portalClient.IsLoopback {
			fatalProbe("probe: --local cannot be used with --upload to a non-local portal target")
		}
		if cfg.RunID == "" {
			authResp, err := portalClient.AuthorizeRun(ctx, *targetID, cfg.TargetURL, "", cfg.Profile)
			if err != nil {
				fatalProbe(fmt.Sprintf("probe: %v", err))
			}
			if authResp.TargetURL != "" && authResp.TargetURL != cfg.TargetURL {
				fatalProbe(fmt.Sprintf("probe: portal authorized target %q does not match -target %q", authResp.TargetURL, cfg.TargetURL))
			}
			cfg.RunID = authResp.RunID
			uploadToken = authResp.UploadToken
			if cfg.BaselineToolHash == "" && authResp.BaselineToolHash != "" {
				cfg.BaselineToolHash = authResp.BaselineToolHash
			}
		}
	}

	report, err := probe.Run(ctx, cfg)
	if err != nil {
		fatalProbe(fmt.Sprintf("probe: %v", err))
	}

	redactor := probe.NewRedactor(tokenA, tokenB)
	outBytes, err := redactor.MarshalRedactedJSON(report)
	if err != nil {
		fatalProbe(fmt.Sprintf("probe: marshaling report: %v", err))
	}
	reportLine := append(append([]byte(nil), outBytes...), '\n')

	// Publish locally and upload independently so a failure in one does not
	// discard the completed report from the other.
	var writeErr error
	if *outPath != "" {
		if err := os.WriteFile(*outPath, reportLine, 0o600); err != nil {
			writeErr = fmt.Errorf("writing report to %s: %w", *outPath, err)
		}
	} else {
		if _, err := os.Stdout.Write(reportLine); err != nil {
			writeErr = fmt.Errorf("writing report to stdout: %w", err)
		}
	}

	var uploadErr error
	if portalClient != nil {
		uploadErr = portalClient.UploadReport(ctx, report.RunID, outBytes, uploadToken)
	}

	if writeErr != nil {
		fatalProbe(fmt.Sprintf("probe: %v", writeErr))
	}
	if uploadErr != nil {
		fatalProbe(fmt.Sprintf("probe: %v", uploadErr))
	}
	return report.ExitCode(threshold)
}

func fatalProbe(msg string) {
	_, _ = fmt.Fprintln(os.Stderr, msg)
	os.Exit(probe.ExitError)
}
