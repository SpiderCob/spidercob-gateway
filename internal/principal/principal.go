// Package principal is the one place the token "sub" convention is parsed and
// formatted: "user:<username>" for a human, "agent:<client_id>" for an agent
// (a non-human identity). Before this package, the prefix was parsed by hand in
// internal/policy, internal/proxy, internal/adminmcp and internal/authserver
// (security review finding #10) -- a change to the encoding had to be made in
// all of them, and missing one meant silent audit misattribution or a
// wrong-reason denial. It deliberately imports nothing from this module, so any
// package can use it without an import cycle.
package principal

import "strings"

// Kind says whether a principal is a human user or an agent.
type Kind int

const (
	KindUser Kind = iota + 1
	KindAgent
)

const (
	userPrefix  = "user:"
	agentPrefix = "agent:"
)

// Principal is a parsed subject: what kind it is and its identifier
// (username for a user, client_id for an agent).
type Principal struct {
	Kind Kind
	ID   string
}

// User returns the principal for a human username.
func User(username string) Principal { return Principal{Kind: KindUser, ID: username} }

// Agent returns the principal for an agent's client_id.
func Agent(clientID string) Principal { return Principal{Kind: KindAgent, ID: clientID} }

// String formats p as a token subject. The zero Principal formats as "".
func (p Principal) String() string {
	switch p.Kind {
	case KindUser:
		return userPrefix + p.ID
	case KindAgent:
		return agentPrefix + p.ID
	default:
		return ""
	}
}

// Parse reads a subject string. It reports ok=false for an unknown prefix and
// for the empty string. A known prefix with nothing after it ("agent:") still
// parses, with an empty ID: callers then look that ID up, find nothing, and fail
// closed -- exactly what the hand-written parsers did, and important for
// authserver.checkSubjectLive, where treating "agent:" as unparseable would let
// the token through unchecked.
func Parse(subject string) (Principal, bool) {
	if id, ok := strings.CutPrefix(subject, userPrefix); ok {
		return User(id), true
	}
	if id, ok := strings.CutPrefix(subject, agentPrefix); ok {
		return Agent(id), true
	}
	return Principal{}, false
}

// ActorFields splits a subject into the two audit-record actor fields: the
// agent's full subject for an agent, or the username for a user. Anything
// unrecognizable yields two empty strings.
func ActorFields(subject string) (nhiSubject, humanUsername string) {
	p, ok := Parse(subject)
	if !ok {
		return "", ""
	}
	if p.Kind == KindAgent {
		return p.String(), ""
	}
	return "", p.ID
}
