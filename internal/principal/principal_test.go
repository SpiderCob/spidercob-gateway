package principal

import "testing"

func TestParseAndFormat(t *testing.T) {
	tests := []struct {
		subject string
		want    Principal
		wantOK  bool
	}{
		{"user:alice", User("alice"), true},
		{"agent:agt_123", Agent("agt_123"), true},
		{"user:a:b", User("a:b"), true}, // only the first prefix is special
		// A known prefix with no ID still parses (empty ID): lookups miss and
		// fail closed, as the old hand-written parsers did.
		{"agent:", Agent(""), true},
		{"user:", User(""), true},
		{"admin:alice", Principal{}, false},
		{"alice", Principal{}, false},
		{"User:alice", Principal{}, false}, // prefix is case-sensitive, as before
		{"", Principal{}, false},
	}
	for _, tt := range tests {
		got, ok := Parse(tt.subject)
		if ok != tt.wantOK || got != tt.want {
			t.Errorf("Parse(%q) = (%+v, %v), want (%+v, %v)", tt.subject, got, ok, tt.want, tt.wantOK)
		}
		if ok && got.String() != tt.subject {
			t.Errorf("round trip: Parse(%q).String() = %q", tt.subject, got.String())
		}
	}
	if (Principal{}).String() != "" {
		t.Error("zero Principal should format as empty string")
	}
}

func TestActorFields(t *testing.T) {
	tests := []struct{ subject, nhi, human string }{
		{"agent:agt_1", "agent:agt_1", ""},
		{"user:alice", "", "alice"},
		{"agent:", "agent:", ""},
		{"garbage", "", ""},
		{"", "", ""},
	}
	for _, tt := range tests {
		nhi, human := ActorFields(tt.subject)
		if nhi != tt.nhi || human != tt.human {
			t.Errorf("ActorFields(%q) = (%q, %q), want (%q, %q)", tt.subject, nhi, human, tt.nhi, tt.human)
		}
	}
}
