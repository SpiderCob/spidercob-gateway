package probe

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var bearerPattern = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*`)

// Redactor strips authentication tokens and secret patterns from evidence,
// curl commands, and serialized JSON reports.
type Redactor struct {
	TokenA string
	TokenB string
}

func NewRedactor(tokenA, tokenB string) *Redactor {
	return &Redactor{
		TokenA: tokenA,
		TokenB: tokenB,
	}
}

func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return s
	}
	out := s
	if r != nil {
		if r.TokenA != "" {
			out = strings.ReplaceAll(out, r.TokenA, "$"+EnvProbeTokenA)
		}
		if r.TokenB != "" {
			out = strings.ReplaceAll(out, r.TokenB, "$"+EnvProbeTokenB)
		}
	}
	out = bearerPattern.ReplaceAllStringFunc(out, func(match string) string {
		if strings.Contains(match, "$"+EnvProbeTokenA) || strings.Contains(match, "$"+EnvProbeTokenB) {
			return match
		}
		parts := strings.SplitN(match, " ", 2)
		if len(parts) == 2 {
			return parts[0] + " [REDACTED]"
		}
		return "[REDACTED]"
	})
	return out
}

func (r *Redactor) redactMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return m
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch val := v.(type) {
		case string:
			out[k] = r.RedactString(val)
		case []string:
			cp := make([]string, len(val))
			for i, item := range val {
				cp[i] = r.RedactString(item)
			}
			out[k] = cp
		case map[string]any:
			out[k] = r.redactMap(val)
		default:
			out[k] = val
		}
	}
	return out
}

func (r *Redactor) RedactReport(rep *Report) {
	if rep == nil {
		return
	}
	rep.TargetURL = r.RedactString(rep.TargetURL)
	for i := range rep.Results {
		res := &rep.Results[i]
		res.Title = r.RedactString(res.Title)
		res.Summary = r.RedactString(res.Summary)
		res.EvidenceRedacted.Curl = r.RedactString(res.EvidenceRedacted.Curl)
		res.EvidenceRedacted.Snippet = r.RedactString(res.EvidenceRedacted.Snippet)
		res.EvidenceRedacted.RequestMeta = r.redactMap(res.EvidenceRedacted.RequestMeta)
		res.EvidenceRedacted.ResponseMeta = r.redactMap(res.EvidenceRedacted.ResponseMeta)
	}
}

// MarshalRedactedJSON redacts the report in-place and runs a final redaction
// pass over the marshaled JSON bytes to guarantee zero secret leakage.
func (r *Redactor) MarshalRedactedJSON(rep *Report) ([]byte, error) {
	r.RedactReport(rep)
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return []byte(r.RedactString(string(data))), nil
}

// BuildCurl constructs a reproducible, redacted curl command for evidence.
func BuildCurl(method, targetURL string, headers map[string]string, tokenEnvVar string) string {
	return BuildCurlWithBody(method, targetURL, headers, "", tokenEnvVar)
}

// BuildCurlWithBody constructs a reproducible, redacted curl command with an
// optional JSON request body for evidence.
func BuildCurlWithBody(method, targetURL string, headers map[string]string, body string, tokenEnvVar string) string {
	var parts []string
	parts = append(parts, "curl", "-sS", "-i", "--max-redirs", "0", "-X", method)

	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if strings.EqualFold(k, "Authorization") {
			continue
		}
		parts = append(parts, "-H", fmt.Sprintf("'%s: %s'", k, headers[k]))
	}
	if tokenEnvVar != "" {
		parts = append(parts, "-H", fmt.Sprintf("\"Authorization: Bearer $%s\"", tokenEnvVar))
	}
	if body != "" {
		escaped := strings.ReplaceAll(body, "'", `'\''`)
		parts = append(parts, "-d", fmt.Sprintf("'%s'", escaped))
	}
	parts = append(parts, fmt.Sprintf("'%s'", targetURL))
	return strings.Join(parts, " ")
}
