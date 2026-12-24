package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGateway_FailedInitializeLeavesNoLiveSession(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstreamURL := "http://" + listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	gw := newHTTPTestGateway(t, upstreamURL)

	for attempt := 1; attempt <= 2; attempt++ {
		rec := doWithSession(gw, "jira", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "connection refused") {
			t.Fatalf("attempt %d: initialize status = %d, body = %s; want 502 from refused upstream", attempt, rec.Code, rec.Body)
		}
		if got := gw.ListSessions(); len(got) != 0 {
			t.Errorf("attempt %d: ListSessions after failed initialize = %+v, want empty", attempt, got)
		}
	}
}

func TestGateway_InitializeHTTPErrorTearsDownOnlyNewSession(t *testing.T) {
	var rejectInitialize atomic.Bool
	var deletions atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Mcp-Session-Id") {
		case "established":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "rejected":
			if r.Method == http.MethodDelete {
				deletions.Add(1)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			if rejectInitialize.Load() {
				w.Header().Set("Mcp-Session-Id", "rejected")
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Mcp-Session-Id", "established")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}
	}))
	t.Cleanup(upstream.Close)
	gw := newHTTPTestGateway(t, upstream.URL)
	sessionID, _ := initialize(t, gw, "jira")
	rejectInitialize.Store(true)

	const body = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	rec := doWithSession(gw, "jira", "", body)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("initialize status = %d, want 503", rec.Code)
	}
	if id := rec.Header().Get("Mcp-Session-Id"); id != "" || len(rec.Result().Cookies()) != 0 {
		t.Error("failed initialize advertised a new session")
	}
	if got := deletions.Load(); got != 1 {
		t.Errorf("DELETE requests for rejected upstream session = %d, want 1", got)
	}

	rec = doWithSession(gw, "jira", sessionID, body)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("existing session's initialize status = %d, want 503", rec.Code)
	}
	if got := gw.ListSessions(); len(got) != 1 || got[0].ID != sessionID {
		t.Errorf("ListSessions after failed initializes = %+v, want only %q", got, sessionID)
	}
}

// TestGateway_ListSessionsReflectsLiveMCPSessions is the Gateway-level
// counterpart to TestSessionManager_ListReturnsLiveSessionsWithPrincipalAndNode
// -- proving the admin-facing surface (issue #35, kill-session) actually
// reflects a real session established through the real ServeHTTP routing
// path, not just sessionManager in isolation.
func TestGateway_ListSessionsReflectsLiveMCPSessions(t *testing.T) {
	gw := newStdioTestGateway(t)

	if got := gw.ListSessions(); len(got) != 0 {
		t.Fatalf("ListSessions before any session exists = %+v, want empty", got)
	}

	sessionID, _ := initialize(t, gw, "echo")

	got := gw.ListSessions()
	if len(got) != 1 {
		t.Fatalf("ListSessions = %+v, want exactly 1", got)
	}
	if got[0].ID != sessionID {
		t.Fatalf("ID = %q, want %q", got[0].ID, sessionID)
	}
	if got[0].Node != "echo" {
		t.Fatalf("Node = %q, want echo", got[0].Node)
	}
	if got[0].Principal != "user:test" {
		t.Fatalf("Principal = %q, want user:test (see fakeValidator)", got[0].Principal)
	}
}

// TestGateway_EndSessionTearsDownRealStdioProcess is the DoD analogue for
// kill-session that MASTER_PLAN.md already set for session mapping itself
// ("killing a session server-side actually terminates the upstream
// connection or child process -- verified against both an HTTP node and a
// stdio node"): EndSession must actually reach the same teardown path a
// session's own owner already gets via DELETE /mcp/{node}, not just stop
// listing it.
func TestGateway_EndSessionTearsDownRealStdioProcess(t *testing.T) {
	gw := newStdioTestGateway(t)
	sessionID, _ := initialize(t, gw, "echo")

	if err := gw.EndSession(context.Background(), sessionID); err != nil {
		t.Fatalf("EndSession: %v", err)
	}

	if got := gw.ListSessions(); len(got) != 0 {
		t.Fatalf("ListSessions after EndSession = %+v, want empty", got)
	}

	// A request bearing the now-dead session ID must be rejected exactly
	// like it already is after a self-initiated DELETE -- never mistaken
	// for a fresh one.
	rec := doWithSession(gw, "echo", sessionID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`)
	if rec.Code != 404 {
		t.Fatalf("status after EndSession = %d, want 404, body = %s", rec.Code, rec.Body.String())
	}
}

// TestGateway_EndSessionTearsDownRealUpstreamHTTPSession is
// TestGateway_EndSessionTearsDownRealStdioProcess's streamable_http
// counterpart -- MASTER_PLAN.md's own DoD bar for session teardown
// ("verified against both an HTTP node and a stdio node") applies just as
// much to this admin-initiated door onto it.
func TestGateway_EndSessionTearsDownRealUpstreamHTTPSession(t *testing.T) {
	upstream, fake := newFakeUpstreamServer()
	t.Cleanup(func() { upstream.Close() })
	gw := newHTTPTestGateway(t, upstream.URL)

	sessionID, _ := initialize(t, gw, "jira")

	if err := gw.EndSession(context.Background(), sessionID); err != nil {
		t.Fatalf("EndSession: %v", err)
	}

	// Assert the *real upstream session* was torn down via a real DELETE,
	// not just the gateway's own bookkeeping.
	if got := fake.deleteCount("upstream-session-1"); got != 1 {
		t.Fatalf("expected exactly one DELETE against the real upstream session, got %d", got)
	}
	if got := gw.ListSessions(); len(got) != 0 {
		t.Fatalf("ListSessions after EndSession = %+v, want empty", got)
	}

	rec := doWithSession(gw, "jira", sessionID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}}`)
	if rec.Code != 404 {
		t.Fatalf("status after EndSession = %d, want 404, body = %s", rec.Code, rec.Body.String())
	}
}

func TestGateway_EndSessionUnknownIDReturnsErrSessionNotFound(t *testing.T) {
	gw := newStdioTestGateway(t)

	err := gw.EndSession(context.Background(), "never-existed")
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("EndSession on unknown id: err = %v, want ErrSessionNotFound", err)
	}
}
