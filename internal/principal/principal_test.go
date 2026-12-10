package principal

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		subject string
		want    Principal
		wantOK  bool
	}{
		{"user", "user:alice", Principal{Kind: KindUser, Name: "alice"}, true},
		{"agent", "agent:agt_ci", Principal{Kind: KindAgent, Name: "agt_ci"}, true},
		{"name containing a colon", "user:alice:ops", Principal{Kind: KindUser, Name: "alice:ops"}, true},
		{"empty name after prefix", "agent:", Principal{Kind: KindAgent}, true},
		{"empty subject", "", Principal{}, false},
		{"bare name", "alice", Principal{}, false},
		{"unknown prefix", "service:svc", Principal{}, false},
		{"wrong case prefix", "User:alice", Principal{}, false},
		{"prefix without colon", "agent", Principal{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Parse(tt.subject)
			if ok != tt.wantOK {
				t.Fatalf("Parse(%q) ok = %v, want %v", tt.subject, ok, tt.wantOK)
			}
			if got != tt.want {
				t.Fatalf("Parse(%q) = %+v, want %+v", tt.subject, got, tt.want)
			}
		})
	}
}

func TestPrincipalString(t *testing.T) {
	tests := []struct {
		name string
		p    Principal
		want string
	}{
		{"user", NewUser("alice"), "user:alice"},
		{"agent", NewAgent("agt_ci"), "agent:agt_ci"},
		{"unknown", Principal{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.p.String(); got != tt.want {
				t.Fatalf("%+v.String() = %q, want %q", tt.p, got, tt.want)
			}
		})
	}
}

func TestParseStringRoundTrip(t *testing.T) {
	for _, subject := range []string{"user:alice", "agent:agt_ci"} {
		p, ok := Parse(subject)
		if !ok {
			t.Fatalf("Parse(%q) ok = false, want true", subject)
		}
		if got := p.String(); got != subject {
			t.Fatalf("Parse(%q).String() = %q, want %q", subject, got, subject)
		}
	}
}
