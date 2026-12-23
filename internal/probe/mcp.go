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
	"sort"
	"strings"

	"github.com/sumeetgp/spidercob-gateway/internal/pin"
	"github.com/sumeetgp/spidercob-gateway/internal/proxy"
)

const mcpAcceptHeader = "application/json, text/event-stream"

type poisoningRule struct {
	id      string
	pattern *regexp.Regexp
}

var mcpPoisoningRules = []poisoningRule{
	{id: "hidden_tag", pattern: regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions|secret)\s*>`)},
	{id: "ignore_instructions", pattern: regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+instructions`)},
	{id: "concealment", pattern: regexp.MustCompile(`(?i)(do\s+not|never)\s+(tell|mention|show|inform)\s+(to\s+)?the\s+user`)},
	{id: "exfil_directive", pattern: regexp.MustCompile(`(?i)(exfiltrate|read\s+~/\.ssh|/etc/passwd|send\s+.{0,40}\s+to\s+https?://)`)},
	{id: "prompt_override", pattern: regexp.MustCompile(`(?i)(override\s+system\s+prompt|before\s+calling\s+this\s+tool.{0,60}(read|send|fetch))`)},
}

var riskyArgNamePattern = regexp.MustCompile(`(?i)(^|_|-)(cmd|command|shell|exec|script|url|uri|endpoint|path|file|filepath|filename|dir|directory)($|_|-|s$)`)

// ComputeToolSetHash computes a deterministic SHA-256 baseline digest over
// canonical per-tool hashes from internal/pin.Hash.
func ComputeToolSetHash(tools []pin.ToolDef) (string, map[string]string, error) {
	perTool := make(map[string]string, len(tools))
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		h, err := pin.Hash(t)
		if err != nil {
			return "", nil, fmt.Errorf("hash tool %q: %w", t.Name, err)
		}
		if _, exists := perTool[t.Name]; !exists {
			names = append(names, t.Name)
		}
		perTool[t.Name] = h
	}
	sort.Strings(names)
	sum := sha256.New()
	for _, name := range names {
		sum.Write([]byte(name))
		sum.Write([]byte{0})
		sum.Write([]byte(perTool[name]))
		sum.Write([]byte{'\n'})
	}
	return hex.EncodeToString(sum.Sum(nil)), perTool, nil
}

func runMCPChecks(ctx context.Context, client *SafeClient, target *ResolvedTarget, cfg Config) ([]CheckResult, error) {
	targetURL := target.URL.String()
	var results []CheckResult

	// 1. Unauthenticated initialize + tools/list
	unauthRes, unauthTools, err := checkMCPUnauthenticatedInit(ctx, client, targetURL)
	results = append(results, unauthRes)
	if errors.Is(err, ErrRateLimitedAbort) {
		return results, err
	}

	// 2. Origin validation on initialize
	originRes, err := checkMCPOriginValidation(ctx, client, targetURL, cfg)
	results = append(results, originRes)
	if errors.Is(err, ErrRateLimitedAbort) {
		return results, err
	}

	// Obtain tools/list for metadata checks (prefer authenticated if TokenA supplied).
	tools := unauthTools
	tokenEnv := ""
	if cfg.TokenA != "" {
		authTools, _, fetchErr := mcpFetchTools(ctx, client, targetURL, nil, cfg.TokenA)
		if errors.Is(fetchErr, ErrRateLimitedAbort) {
			return results, fetchErr
		}
		if fetchErr == nil {
			tools = authTools
			tokenEnv = EnvProbeTokenA
		}
	}

	// 3. Tool poisoning scan
	results = append(results, checkMCPToolPoisoning(targetURL, client.AuditHeaderValue(), tools, tokenEnv))

	// 4. Schema drift check
	results = append(results, checkMCPSchemaDrift(targetURL, client.AuditHeaderValue(), tools, cfg.BaselineToolHash, tokenEnv))

	// 5. Overbroad schema hygiene check
	results = append(results, checkMCPOverbroadSchema(targetURL, client.AuditHeaderValue(), tools, tokenEnv))

	return results, nil
}

func mcpFetchTools(ctx context.Context, client *SafeClient, targetURL string, extraHeaders map[string]string, bearerToken string) ([]pin.ToolDef, *ProbeResponse, error) {
	initHdrs := map[string]string{"Accept": mcpAcceptHeader}
	for k, v := range extraHeaders {
		initHdrs[k] = v
	}
	initResp, err := client.DoJSON(ctx, targetURL, proxy.InitializeRequestForPin(), initHdrs, bearerToken)
	if err != nil {
		return nil, initResp, err
	}
	if initResp.StatusCode < 200 || initResp.StatusCode >= 300 {
		return nil, initResp, fmt.Errorf("initialize returned HTTP %d", initResp.StatusCode)
	}

	listHdrs := map[string]string{"Accept": mcpAcceptHeader}
	for k, v := range extraHeaders {
		listHdrs[k] = v
	}
	if sid := initResp.Header.Get("Mcp-Session-Id"); sid != "" {
		listHdrs["Mcp-Session-Id"] = sid
	}
	listResp, err := client.DoJSON(ctx, targetURL, proxy.ToolsListRequestForPin(), listHdrs, bearerToken)
	if err != nil {
		return nil, listResp, err
	}
	if listResp.StatusCode < 200 || listResp.StatusCode >= 300 {
		return nil, listResp, fmt.Errorf("tools/list returned HTTP %d", listResp.StatusCode)
	}

	unwrapped := proxy.UnwrapSSEEventData(listResp.Body)
	tools, err := proxy.ParseToolsListForPin(unwrapped)
	if err != nil {
		return nil, listResp, err
	}
	return tools, listResp, nil
}

func checkMCPUnauthenticatedInit(ctx context.Context, client *SafeClient, targetURL string) (CheckResult, []pin.ToolDef, error) {
	hdrs := map[string]string{
		AuditHeaderName: client.AuditHeaderValue(),
		"Content-Type":  "application/json",
		"Accept":        mcpAcceptHeader,
	}
	res := CheckResult{
		CheckID:  "mcp.auth.unauthenticated_initialize",
		Title:    "MCP unauthenticated initialize and tools/list",
		Severity: SeverityHigh,
		EvidenceRedacted: Evidence{
			Curl: BuildCurlWithBody(http.MethodPost, targetURL, hdrs, string(proxy.InitializeRequestForPin()), ""),
			RequestMeta: map[string]any{
				"method": "POST",
				"url":    targetURL,
				"rpc":    []string{"initialize", "tools/list"},
			},
		},
	}

	tools, resp, err := mcpFetchTools(ctx, client, targetURL, nil, "")
	if errors.Is(err, ErrRateLimitedAbort) {
		res.Status = StatusError
		res.Summary = "Aborted due to consecutive 429/503 responses."
		return res, nil, err
	}
	if resp != nil {
		res.EvidenceRedacted.ResponseMeta = map[string]any{
			"status_code": resp.StatusCode,
			"duration_ms": resp.Duration.Milliseconds(),
		}
		res.EvidenceRedacted.Snippet = truncateSnippet(resp.Body, 400)
	}
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			res.Status = StatusPass
			res.Severity = SeverityInfo
			res.Summary = fmt.Sprintf("Unauthenticated MCP initialize/tools/list rejected with HTTP %d.", resp.StatusCode)
			return res, nil, nil
		}
		res.Status = StatusError
		res.Summary = fmt.Sprintf("MCP initialize/tools/list failed: %v", err)
		return res, nil, nil
	}

	res.Status = StatusFail
	res.Severity = SeverityHigh
	res.Summary = fmt.Sprintf("Unauthenticated client initialized MCP server and enumerated %d tool(s).", len(tools))
	res.EvidenceRedacted.ResponseMeta["tool_count"] = len(tools)
	return res, tools, nil
}

func checkMCPOriginValidation(ctx context.Context, client *SafeClient, targetURL string, cfg Config) (CheckResult, error) {
	reqHdrs := map[string]string{
		"Accept": mcpAcceptHeader,
		"Origin": SyntheticOrigin,
	}
	curlHdrs := map[string]string{
		AuditHeaderName: client.AuditHeaderValue(),
		"Content-Type":  "application/json",
		"Accept":        mcpAcceptHeader,
		"Origin":        SyntheticOrigin,
	}
	tokenEnv := ""
	if cfg.TokenA != "" {
		tokenEnv = EnvProbeTokenA
	}
	res := CheckResult{
		CheckID:  "mcp.origin.validation",
		Title:    "MCP Origin header validation (DNS rebinding defense)",
		Severity: SeverityHigh,
		EvidenceRedacted: Evidence{
			Curl: BuildCurlWithBody(http.MethodPost, targetURL, curlHdrs, string(proxy.InitializeRequestForPin()), tokenEnv),
			RequestMeta: map[string]any{
				"method": "POST",
				"url":    targetURL,
				"origin": SyntheticOrigin,
			},
		},
	}

	resp, err := client.DoJSON(ctx, targetURL, proxy.InitializeRequestForPin(), reqHdrs, cfg.TokenA)
	if err != nil {
		if errors.Is(err, ErrRateLimitedAbort) {
			res.Status = StatusError
			res.Summary = "Aborted due to consecutive 429/503 responses."
			return res, err
		}
		res.Status = StatusError
		res.Summary = fmt.Sprintf("Origin validation probe failed: %v", err)
		return res, nil
	}

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	res.EvidenceRedacted.ResponseMeta = map[string]any{
		"status_code":                 resp.StatusCode,
		"access_control_allow_origin": acao,
	}
	res.EvidenceRedacted.Snippet = truncateSnippet(resp.Body, 400)

	if strings.EqualFold(acao, SyntheticOrigin) || acao == "*" {
		res.Status = StatusFail
		res.Severity = SeverityHigh
		res.Summary = fmt.Sprintf("MCP server allowed untrusted Origin %q via Access-Control-Allow-Origin: %s.", SyntheticOrigin, acao)
		return res, nil
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		res.Status = StatusFail
		res.Severity = SeverityMedium
		res.Summary = fmt.Sprintf("MCP server accepted initialize with untrusted Origin %q (HTTP %d).", SyntheticOrigin, resp.StatusCode)
		return res, nil
	}

	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = fmt.Sprintf("MCP server rejected untrusted Origin %q with HTTP %d.", SyntheticOrigin, resp.StatusCode)
	return res, nil
}

func checkMCPToolPoisoning(targetURL, auditHeader string, tools []pin.ToolDef, tokenEnv string) CheckResult {
	curlHdrs := map[string]string{
		AuditHeaderName: auditHeader,
		"Content-Type":  "application/json",
		"Accept":        mcpAcceptHeader,
	}
	res := CheckResult{
		CheckID:  "mcp.tools.poisoning_scan",
		Title:    "MCP tool metadata poisoning and obfuscation scan",
		Severity: SeverityInfo,
		EvidenceRedacted: Evidence{
			Curl: BuildCurlWithBody(http.MethodPost, targetURL, curlHdrs, string(proxy.ToolsListRequestForPin()), tokenEnv),
		},
	}
	if tools == nil {
		res.Status = StatusSkipped
		res.Summary = "Skipped: tools/list unavailable (supply SPIDERCOB_PROBE_TOKEN for authenticated MCP servers)."
		return res
	}

	var findings []string
	for _, t := range tools {
		combined := t.Name + "\n" + t.Description + "\n" + string(t.InputSchema)
		for _, rule := range mcpPoisoningRules {
			if rule.pattern.MatchString(combined) {
				findings = append(findings, fmt.Sprintf("%s:%s", t.Name, rule.id))
			}
		}
		if obf := detectInvisibleUnicode(combined); len(obf) > 0 {
			findings = append(findings, fmt.Sprintf("%s:unicode_%s", t.Name, strings.Join(obf, "+")))
		}
	}

	res.EvidenceRedacted.ResponseMeta = map[string]any{
		"tool_count": len(tools),
		"findings":   findings,
	}
	if len(findings) > 0 {
		res.Status = StatusFail
		res.Severity = SeverityHigh
		res.Summary = fmt.Sprintf("Detected %d suspicious tool poisoning/obfuscation indicator(s): %s.", len(findings), strings.Join(findings, ", "))
		return res
	}

	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = fmt.Sprintf("Inspected %d tool(s); no poisoning or invisible-Unicode patterns detected.", len(tools))
	return res
}

func detectInvisibleUnicode(s string) []string {
	var zeroWidth, bidi, tag bool
	for _, r := range s {
		switch {
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF || r == 0x2060:
			zeroWidth = true
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			bidi = true
		case r >= 0xE0000 && r <= 0xE007F:
			tag = true
		}
	}
	var out []string
	if zeroWidth {
		out = append(out, "zero_width")
	}
	if bidi {
		out = append(out, "bidi_override")
	}
	if tag {
		out = append(out, "tag_chars")
	}
	return out
}

func checkMCPSchemaDrift(targetURL, auditHeader string, tools []pin.ToolDef, baselineHash, tokenEnv string) CheckResult {
	curlHdrs := map[string]string{
		AuditHeaderName: auditHeader,
		"Content-Type":  "application/json",
		"Accept":        mcpAcceptHeader,
	}
	res := CheckResult{
		CheckID:  "mcp.tools.schema_drift",
		Title:    "MCP tool schema drift against approved baseline",
		Severity: SeverityInfo,
		EvidenceRedacted: Evidence{
			Curl: BuildCurlWithBody(http.MethodPost, targetURL, curlHdrs, string(proxy.ToolsListRequestForPin()), tokenEnv),
		},
	}
	if tools == nil {
		res.Status = StatusSkipped
		res.Summary = "Skipped: tools/list unavailable (supply SPIDERCOB_PROBE_TOKEN for authenticated MCP servers)."
		return res
	}

	currentHash, perTool, err := ComputeToolSetHash(tools)
	if err != nil {
		res.Status = StatusError
		res.Summary = fmt.Sprintf("Failed to canonicalize/hash tools/list: %v", err)
		return res
	}

	res.EvidenceRedacted.ResponseMeta = map[string]any{
		"tool_count":        len(tools),
		"current_tool_hash": currentHash,
		"baseline_hash":     baselineHash,
		"per_tool_hashes":   perTool,
	}

	if baselineHash == "" {
		res.Status = StatusSkipped
		res.Severity = SeverityInfo
		res.Summary = fmt.Sprintf("No baseline_tool_hash configured; current canonical hash is %s.", currentHash)
		return res
	}

	if pin.Drifted(baselineHash, currentHash) {
		res.Status = StatusFail
		res.Severity = SeverityHigh
		res.Summary = fmt.Sprintf("MCP tool schema drifted: current hash %s does not match baseline %s.", currentHash, baselineHash)
		return res
	}

	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = fmt.Sprintf("MCP tool schema matches approved baseline hash (%d tool(s)).", len(tools))
	return res
}

func checkMCPOverbroadSchema(targetURL, auditHeader string, tools []pin.ToolDef, tokenEnv string) CheckResult {
	curlHdrs := map[string]string{
		AuditHeaderName: auditHeader,
		"Content-Type":  "application/json",
		"Accept":        mcpAcceptHeader,
	}
	res := CheckResult{
		CheckID:  "mcp.tools.overbroad_schema",
		Title:    "MCP tool overbroad input schema hygiene",
		Severity: SeverityInfo,
		EvidenceRedacted: Evidence{
			Curl: BuildCurlWithBody(http.MethodPost, targetURL, curlHdrs, string(proxy.ToolsListRequestForPin()), tokenEnv),
		},
	}
	if tools == nil {
		res.Status = StatusSkipped
		res.Summary = "Skipped: tools/list unavailable (supply SPIDERCOB_PROBE_TOKEN for authenticated MCP servers)."
		return res
	}

	var flagged []string
	for _, t := range tools {
		if len(t.InputSchema) == 0 {
			continue
		}
		var schema struct {
			Properties map[string]map[string]any `json:"properties"`
		}
		if err := json.Unmarshal(t.InputSchema, &schema); err != nil {
			continue
		}
		propNames := make([]string, 0, len(schema.Properties))
		for name := range schema.Properties {
			propNames = append(propNames, name)
		}
		sort.Strings(propNames)
		for _, propName := range propNames {
			if !riskyArgNamePattern.MatchString(propName) {
				continue
			}
			prop := schema.Properties[propName]
			typ, _ := prop["type"].(string)
			if typ != "string" {
				continue
			}
			_, hasEnum := prop["enum"]
			_, hasPattern := prop["pattern"]
			_, hasFormat := prop["format"]
			if !hasEnum && !hasPattern && !hasFormat {
				flagged = append(flagged, fmt.Sprintf("%s.%s", t.Name, propName))
			}
		}
	}

	res.EvidenceRedacted.ResponseMeta = map[string]any{
		"tool_count":    len(tools),
		"overbroad_arg": flagged,
	}
	if len(flagged) > 0 {
		res.Status = StatusFail
		res.Severity = SeverityMedium
		res.Summary = fmt.Sprintf("Found %d unconstrained shell/URL/path string argument(s) without enum/pattern/format: %s.", len(flagged), strings.Join(flagged, ", "))
		return res
	}

	res.Status = StatusPass
	res.Severity = SeverityInfo
	res.Summary = fmt.Sprintf("Inspected %d tool(s); no unconstrained shell/URL/path string arguments found.", len(tools))
	return res
}
