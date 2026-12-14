package adminapi

import (
	"net/http/httptest"
	"testing"
)

// The admin API must parse the Authorization header exactly like the data
// plane does (internal/proxy), so a client valid on one isn't rejected on the
// other. Finding #7.
func TestBearerToken(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
		wantOK bool
	}{
		{"canonical", "Bearer abc", "abc", true},
		{"lowercase scheme", "bearer abc", "abc", true},
		{"uppercase scheme", "BEARER abc", "abc", true},
		{"extra spaces", "Bearer    abc", "abc", true},
		{"tab separator", "Bearer\tabc", "abc", true},
		{"trailing whitespace", "Bearer abc  ", "abc", true},
		{"no separator", "Bearerabc", "", false},
		{"scheme only", "Bearer", "", false},
		{"scheme and spaces only", "Bearer   ", "", false},
		{"other scheme", "Basic abc", "", false},
		{"empty", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			got, ok := bearerToken(r)
			if ok != tt.wantOK || got != tt.want {
				t.Fatalf("bearerToken(%q) = (%q, %v), want (%q, %v)", tt.header, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}
