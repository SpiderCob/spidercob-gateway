// Package principal parses and formats the principal encodings carried
// in the token subject (sub) claim: "user:<username>" for humans and
// "agent:<client_id>" for non-human identities. It is the one place that
// convention is implemented, shared by every reader and writer of it, so
// the encoding can never drift between policy evaluation, audit
// attribution, the admin MCP server, and token validation.
package principal

import "strings"

// Kind is which of the two subject prefixes a Principal carries.
type Kind string

const (
	// KindUser identifies a human principal, encoded "user:<username>".
	KindUser Kind = "user"
	// KindAgent identifies a non-human identity, encoded
	// "agent:<client_id>".
	KindAgent Kind = "agent"
)

// Principal is a parsed token subject.
type Principal struct {
	Kind Kind
	// Name is the username for KindUser, or the client_id for KindAgent.
	Name string
}

// Parse parses subject. Only the two known prefixes are recognized; a
// subject that matches neither is reported as not ok, with the zero
// Principal, rather than guessed at. A recognized prefix with an empty
// name is still that kind: the token issuer never produces one, and
// callers' store lookups already treat the empty name as not found, so
// keeping it fail-closed is their existing behavior, not a parse error
// here.
func Parse(subject string) (Principal, bool) {
	if name, ok := strings.CutPrefix(subject, string(KindUser)+":"); ok {
		return Principal{Kind: KindUser, Name: name}, true
	}
	if name, ok := strings.CutPrefix(subject, string(KindAgent)+":"); ok {
		return Principal{Kind: KindAgent, Name: name}, true
	}
	return Principal{}, false
}

// NewUser returns the Principal for a human username.
func NewUser(username string) Principal {
	return Principal{Kind: KindUser, Name: username}
}

// NewAgent returns the Principal for a non-human identity's client_id.
func NewAgent(clientID string) Principal {
	return Principal{Kind: KindAgent, Name: clientID}
}

// String formats p back into its subject encoding. An unknown principal
// formats as the empty string, matching Parse's zero value.
func (p Principal) String() string {
	switch p.Kind {
	case KindUser, KindAgent:
		return string(p.Kind) + ":" + p.Name
	default:
		return ""
	}
}
