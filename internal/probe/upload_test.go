package probe

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPortalClientAuthorizeAndUpload(t *testing.T) {
	var authHeader, uploadHeader string
	var uploadedBody []byte

	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/prove/targets/tgt-1/runs":
			authHeader = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"run_id":"run-portal-42","upload_token":"grant-tok-77"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/prove/targets/tgt-unverified/runs":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"detail":"target not verified"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/prove/runs/run-portal-42/report":
			uploadHeader = r.Header.Get("Authorization")
			uploadedBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ingested"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer portal.Close()

	client, err := NewPortalClient(portal.URL, "org-api-key-1", 5*time.Second)
	if err != nil {
		t.Fatalf("NewPortalClient: %v", err)
	}

	// Unverified target must fail with 403 error.
	if _, err := client.AuthorizeRun(context.Background(), "tgt-unverified", "https://example.com", "", "strict_prod"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error for unverified target, got %v", err)
	}

	// Verified target authorizes and uploads report.
	authResp, err := client.AuthorizeRun(context.Background(), "tgt-1", "https://example.com", "client-1", "strict_prod")
	if err != nil {
		t.Fatalf("AuthorizeRun: %v", err)
	}
	if authResp.RunID != "run-portal-42" || authResp.UploadToken != "grant-tok-77" {
		t.Fatalf("unexpected AuthorizeRunResponse: %+v", authResp)
	}
	if authHeader != "Bearer org-api-key-1" {
		t.Fatalf("unexpected authorize header: %q", authHeader)
	}

	repBytes, _ := json.Marshal(Report{SchemaVersion: SchemaVersion, RunID: authResp.RunID, Status: RunStatusCompleted})
	if err := client.UploadReport(context.Background(), authResp.RunID, repBytes, authResp.UploadToken); err != nil {
		t.Fatalf("UploadReport: %v", err)
	}
	if uploadHeader != "Bearer grant-tok-77" {
		t.Fatalf("unexpected upload header: %q", uploadHeader)
	}
	if !strings.Contains(string(uploadedBody), "run-portal-42") {
		t.Fatalf("uploaded body missing run_id: %s", string(uploadedBody))
	}
}

func TestPortalClientRejectsPlaintextNonLoopback(t *testing.T) {
	if _, err := NewPortalClient("http://portal.example.com", "secret", 5*time.Second); err == nil {
		t.Fatal("expected error for plaintext HTTP to non-loopback portal")
	}
}
