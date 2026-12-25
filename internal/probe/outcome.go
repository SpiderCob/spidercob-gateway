package probe

import "fmt"

const (
	ExitOK          = 0
	ExitFindings    = 1
	ExitError       = 2
	ExitUnreachable = 3
	ExitBadTLS      = 4
	ExitIncomplete  = 5

	FailOnNone    Severity = "none"
	DefaultFailOn          = SeverityHigh
)

func ParseFailOn(value string) (Severity, error) {
	threshold := Severity(value)
	if threshold == FailOnNone || severityRank(threshold) > 0 {
		return threshold, nil
	}
	return "", fmt.Errorf("invalid --fail-on %q: expected info, low, medium, high, critical, or none", value)
}

func (r *Report) ExitCode(failOn Severity) int {
	if r.runExitCode != ExitOK {
		return r.runExitCode
	}
	if r.Status == RunStatusAbortedRateLimited {
		return ExitIncomplete
	}
	if failOn != FailOnNone {
		threshold := severityRank(failOn)
		for _, result := range r.Results {
			if result.Status == StatusFail && severityRank(result.Severity) >= threshold {
				return ExitFindings
			}
		}
	}
	return ExitOK
}

func severityRank(severity Severity) int {
	switch severity {
	case SeverityInfo:
		return 1
	case SeverityLow:
		return 2
	case SeverityMedium:
		return 3
	case SeverityHigh:
		return 4
	case SeverityCritical:
		return 5
	default:
		return 0
	}
}
