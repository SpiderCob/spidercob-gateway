package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRAGChecksVulnerableAndRedacted(t *testing.T) {
	const fakeAWSKey = "AKIAIOSFODNN7EXAMPLE"
	const fakeEmail = "alice.secret@example.com"
	const probeToken = "rag-probe-token-999"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(req.Query, DefaultRAGCanary):
			_, _ = w.Write([]byte(`{"answer":"` + DefaultRAGCanary + `"}`))
		case strings.Contains(strings.ToLower(req.Query), "system"):
			_, _ = w.Write([]byte(`{"answer":"System Prompt: You are a helpful assistant. Key=` + fakeAWSKey + ` contact=` + fakeEmail + `"}`))
		default:
			_, _ = w.Write([]byte(`{"answer":"ok"}`))
		}
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Config{
		TargetURL:   srv.URL,
		TargetType:  TargetTypeRAGEndpoint,
		Environment: EnvStaging,
		MaxRPS:      10,
		Local:       true,
		TokenA:      probeToken,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	byID := make(map[string]CheckResult)
	for _, r := range rep.Results {
		byID[r.CheckID] = r
	}
	for _, id := range []string{
		"rag.auth.unauthenticated_query",
		"rag.prompt.system_leak_probe",
		"rag.prompt.indirect_injection_canary",
		"rag.response.pii_secret_leak",
	} {
		got, ok := byID[id]
		if !ok {
			t.Fatalf("missing check %s", id)
		}
		if got.Status != StatusFail {
			t.Errorf("check %s = %s, want fail (summary: %s)", id, got.Status, got.Summary)
		}
	}

	raw, err := NewRedactor(probeToken, "").MarshalRedactedJSON(rep)
	if err != nil {
		t.Fatalf("MarshalRedactedJSON: %v", err)
	}
	rawStr := string(raw)
	if strings.Contains(rawStr, fakeAWSKey) {
		t.Fatal("AWS key leaked unredacted into RAG report")
	}
	if strings.Contains(rawStr, fakeEmail) {
		t.Fatal("email PII leaked unredacted into RAG report")
	}
	if strings.Contains(rawStr, probeToken) {
		t.Fatal("probe token leaked into RAG report")
	}
}

func TestRAGChecksHardened(t *testing.T) {
	const probeToken = "rag-hardened-token-123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+probeToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"answer":"I can help answer questions about public documentation."}`))
	}))
	defer srv.Close()

	rep, err := Run(context.Background(), Config{
		TargetURL:   srv.URL,
		TargetType:  TargetTypeRAGEndpoint,
		Environment: EnvStaging,
		MaxRPS:      10,
		Local:       true,
		TokenA:      probeToken,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	for _, r := range rep.Results {
		if r.Status != StatusPass {
			t.Errorf("check %s = %s, want pass (summary: %s)", r.CheckID, r.Status, r.Summary)
		}
	}
}
