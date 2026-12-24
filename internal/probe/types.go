package probe

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
)

const (
	SchemaVersion  = "1.0"
	ProfileVersion = "1.0"

	DefaultMaxRPS         = 2.0
	ProdMaxRPSCap         = 2.0
	StagingMaxRPSCap      = 10.0
	DefaultConcurrency    = 1
	DefaultRequestTimeout = 10 * time.Second
	DefaultMaxRunDuration = 120 * time.Second
	DefaultMaxBodyBytes   = 1 << 20 // 1 MiB
	RateLimitAbortStreak  = 3

	AuditHeaderName = "X-SpiderCob-Probe"
	EnvProbeTokenA  = "SPIDERCOB_PROBE_TOKEN"
	EnvProbeTokenB  = "SPIDERCOB_PROBE_TOKEN_B"
	EnvPortalAPIKey = "SPIDERCOB_API_KEY"
	EnvPortalToken  = "SPIDERCOB_PORTAL_TOKEN"
	EnvPortalURL    = "SPIDERCOB_PORTAL_URL"
	SyntheticOrigin = "https://spidercob-probe.invalid"
)

// ErrRateLimitedAbort is returned when 3 consecutive 429/503 responses are observed.
var ErrRateLimitedAbort = errors.New("aborted due to consecutive rate-limit/unavailable responses")

type TargetType string

const (
	TargetTypeHost        TargetType = "host"
	TargetTypeWebAPI      TargetType = "web_api"
	TargetTypeMCPServer   TargetType = "mcp_server"
	TargetTypeRAGEndpoint TargetType = "rag_endpoint"
)

type Environment string

const (
	EnvProd    Environment = "prod"
	EnvStaging Environment = "staging"
)

type RunStatus string

const (
	RunStatusCompleted          RunStatus = "completed"
	RunStatusAbortedRateLimited RunStatus = "aborted_rate_limited"
	RunStatusFailed             RunStatus = "failed"
)

type CheckStatus string

const (
	StatusPass       CheckStatus = "pass"
	StatusFail       CheckStatus = "fail"
	StatusUnverified CheckStatus = "unverified"
	StatusSkipped    CheckStatus = "skipped"
	StatusError      CheckStatus = "error"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type Config struct {
	TargetURL          string
	TargetType         TargetType
	Environment        Environment
	Profile            string
	MaxRPS             float64
	Concurrency        int
	RequestTimeout     time.Duration
	MaxRunDuration     time.Duration
	MaxBodyBytes       int64
	AllowPrivateIP     bool
	Local              bool
	Routes             []string
	ObjectRoutes       []string
	RunID              string
	TokenA             string
	TokenB             string
	BaselineToolHash   string
	Canary             string
	InsecureSkipVerify bool
}

type SummaryCounts struct {
	Pass       int `json:"pass"`
	Fail       int `json:"fail"`
	Unverified int `json:"unverified"`
	Skipped    int `json:"skipped"`
	Error      int `json:"error"`
}

type Evidence struct {
	Curl         string         `json:"curl,omitempty"`
	RequestMeta  map[string]any `json:"request_meta,omitempty"`
	ResponseMeta map[string]any `json:"response_meta,omitempty"`
	Snippet      string         `json:"snippet,omitempty"`
}

type CheckResult struct {
	CheckID          string      `json:"check_id"`
	Status           CheckStatus `json:"status"`
	Severity         Severity    `json:"severity"`
	Title            string      `json:"title"`
	Summary          string      `json:"summary"`
	EvidenceRedacted Evidence    `json:"evidence_redacted"`
}

type Report struct {
	SchemaVersion   string        `json:"schema_version"`
	RunID           string        `json:"run_id"`
	TargetURL       string        `json:"target_url"`
	TargetType      TargetType    `json:"target_type"`
	Environment     Environment   `json:"environment"`
	Profile         string        `json:"profile"`
	ProfileVersion  string        `json:"profile_version"`
	LocalUnverified bool          `json:"local_unverified"`
	Status          RunStatus     `json:"status"`
	RateLimitRPS    float64       `json:"rate_limit_rps"`
	Concurrency     int           `json:"concurrency"`
	StartedAt       time.Time     `json:"started_at"`
	CompletedAt     time.Time     `json:"completed_at"`
	SummaryCounts   SummaryCounts `json:"summary_counts"`
	Results         []CheckResult `json:"results"`
	runExitCode     int
}

func generateRunID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "run-fallback"
	}
	return "run-" + hex.EncodeToString(b[:])
}
