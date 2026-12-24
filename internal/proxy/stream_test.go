package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SpiderCob/spidercob-gateway/internal/config"
	"github.com/SpiderCob/spidercob-gateway/internal/metrics"
	"github.com/SpiderCob/spidercob-gateway/internal/policy"
	"github.com/SpiderCob/spidercob-gateway/internal/store"
)

func upstreamRPCMethod(body []byte) string {
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(body, &fields)
	var method string
	_ = json.Unmarshal(fields["method"], &method)
	return method
}

// fakeAWSKeyHead/fakeAWSKeyTail are a fake AWS-access-key-shaped test
// fixture, built from concatenated pieces rather than one contiguous
// literal so this repo's own dlp-scan pre-commit hook doesn't flag it as
// a real leaked credential -- CONTEXT.md's documented precedent from
// issue #52 (restructure the fixture, don't look for a suppression
// flag). Mirrors internal/scan's identically-purposed package-level
// vars of the same name; duplicated here rather than exported across
// packages since it's test-only fixture data, not production surface.
var (
	fakeAWSKeyHead = "AKIA" + "ABCDE"
	fakeAWSKeyTail = "FGHIJKLMNOP"
)

// capturingWriter is an http.ResponseWriter + http.Flusher test double that
// records every Write call *separately* (unlike httptest.ResponseRecorder,
// which only exposes the final concatenated body) -- the only way to prove
// a response was genuinely delivered incrementally, not buffered and sent
// as one blob that merely happens to contain the right bytes (issue #55
// spec, Testing Decisions: "not just correctness of the end result").
type capturingWriter struct {
	mu      sync.Mutex
	header  http.Header
	status  int
	writes  [][]byte
	flushes int
}

func newCapturingWriter() *capturingWriter {
	return &capturingWriter{header: make(http.Header)}
}

func (c *capturingWriter) Header() http.Header { return c.header }

func (c *capturingWriter) WriteHeader(code int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status = code
}

func (c *capturingWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (c *capturingWriter) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flushes++
}

func (c *capturingWriter) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.writes)
}

func (c *capturingWriter) body() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []byte
	for _, w := range c.writes {
		out = append(out, w...)
	}
	return out
}

// newSSEUpstreamServer is a real, minimal streamable_http MCP-shaped test
// upstream that responds to every request with a real text/event-stream
// response, writing chunks one at a time with an explicit Flush and a
// short delay between them so the two flushed segments are actually
// delivered as separate reads on the gateway's side rather than coalesced
// by TCP into one -- the same real-incrementality concern
// TestGateway_SSEResponse_DeliversChunksIncrementally exists to prove.
func newSSEUpstreamServer(t *testing.T, chunks [][]byte, delay time.Duration) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	nextID := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)

		if req.Method == "initialize" {
			mu.Lock()
			nextID++
			id := "sse-upstream-session-" + strconv.Itoa(nextID)
			mu.Unlock()
			w.Header().Set("Mcp-Session-Id", id)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for i, c := range chunks {
			_, _ = w.Write(c)
			if flusher != nil {
				flusher.Flush()
			}
			if delay > 0 && i < len(chunks)-1 {
				time.Sleep(delay)
			}
		}
	}))
}

func newSSETestGateway(t *testing.T, upstreamURL string) *Gateway {
	t.Helper()
	cfg := &config.Config{
		Listen:                    ":0",
		IdleSessionTimeoutSeconds: 60,
		Nodes: []config.Node{
			{Name: "streamy", Transport: config.TransportStreamableHTTP, UpstreamURL: upstreamURL},
		},
	}
	gw, err := New(cfg, fakeValidator{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	gw.policy = policy.AllowAll{}
	t.Cleanup(func() {
		if err := gw.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return gw
}

func TestGateway_SSEResponse_DeliversChunksIncrementally(t *testing.T) {
	upstream := newSSEUpstreamServer(t, [][]byte{bytes.Repeat([]byte("f"), 5000), []byte("-tail")}, 30*time.Millisecond)
	t.Cleanup(func() { upstream.Close() })
	gw := newSSETestGateway(t, upstream.URL)

	sessionID, _ := initialize(t, gw, "streamy")

	req := httptest.NewRequest(http.MethodPost, "/mcp/streamy/", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tail_log"}}`))
	authorize(req)
	req.Header.Set("Mcp-Session-Id", sessionID)
	cw := newCapturingWriter()
	gw.ServeHTTP(cw, req)

	if cw.writeCount() < 2 {
		t.Fatalf("expected the response to arrive as multiple separate writes (real streaming), got %d: %q", cw.writeCount(), cw.body())
	}
	if cw.flushes == 0 {
		t.Fatal("expected at least one Flush call -- a streamed response that's never flushed defeats the point")
	}
	want := strings.Repeat("f", 5000) + "-tail"
	if got := string(cw.body()); got != want {
		t.Fatalf("got body of length %d, want length %d (mismatch)", len(got), len(want))
	}
	if metrics.StreamedResponses.Value("streamy") == 0 {
		t.Error("expected metrics.StreamedResponses to have incremented for node streamy")
	}
}

func TestGateway_SSEResponse_DeliversResultBeyondUpstreamTimeout(t *testing.T) {
	const result = "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n\n"
	upstream := newSSEUpstreamServer(t, [][]byte{[]byte(": working\n\n"), []byte(result)}, 250*time.Millisecond)
	t.Cleanup(upstream.Close)
	gw := newSSETestGateway(t, upstream.URL)
	gw.client.Timeout = 100 * time.Millisecond
	sessionID, _ := initialize(t, gw, "streamy")

	rec := doWithSession(gw, "streamy", sessionID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_tool"}}`)
	if rec.Code != http.StatusOK || rec.Body.String() != ": working\n\n"+result {
		t.Fatalf("HTTP %d body = %q; want HTTP 200 with delayed JSON-RPC result %q", rec.Code, rec.Body.String(), result)
	}
}

func TestGateway_SSEResponse_KeepsSessionActiveUntilStreamEnds(t *testing.T) {
	const result = "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}\n\n"
	finish := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, _ := io.ReadAll(r.Body)
		switch upstreamRPCMethod(body) {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "upstream-session")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":3,"result":{"tools":[]}}`)
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			select {
			case <-finish:
				_, _ = io.WriteString(w, result)
			case <-r.Context().Done():
			}
		}
	}))
	t.Cleanup(upstream.Close)
	gw := newSSETestGateway(t, upstream.URL)
	sessionID, _ := initialize(t, gw, "streamy")
	sess, ok := gw.sessions.get(sessionID)
	if !ok {
		t.Fatal("initialized session not found")
	}
	downstream := httptest.NewServer(gw)
	t.Cleanup(downstream.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, downstream.URL+"/mcp/streamy/", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_tool"}}`))
	if err != nil {
		t.Fatal(err)
	}
	authorize(req)
	req.Header.Set("Mcp-Session-Id", sessionID)
	resp, err := downstream.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	expireIdleClock := func() {
		sess.mu.Lock()
		sess.lastActive = time.Now().Add(-gw.sessions.idleTimeout)
		sess.mu.Unlock()
	}
	expireIdleClock()
	gw.sessions.reapIdle(ctx)
	if _, ok := gw.sessions.get(sessionID); !ok {
		t.Fatal("reaper removed the session while its SSE response was still open")
	}

	close(finish)
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != result {
		t.Fatalf("HTTP %d body = %q, error = %v; want HTTP 200 with final result %q", resp.StatusCode, body, err, result)
	}
	gw.sessions.reapIdle(ctx)
	const listRequest = `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`
	if rec := doWithSession(gw, "streamy", sessionID, listRequest); rec.Code != http.StatusOK {
		t.Fatalf("request after stream ended: HTTP %d, body = %s", rec.Code, rec.Body)
	}

	expireIdleClock()
	gw.sessions.reapIdle(ctx)
	if rec := doWithSession(gw, "streamy", sessionID, listRequest); rec.Code != http.StatusNotFound {
		t.Fatalf("request after idle timeout: HTTP %d, want 404", rec.Code)
	}
}

func TestGateway_SSEResponse_DistinguishesEOFAndReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name, length string
		wantReadErr  bool
	}{
		{name: "empty stream"},
		{name: "interrupted stream", length: "128", wantReadErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if upstreamRPCMethod(body) == "initialize" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				if tc.length != "" {
					w.Header().Set("Content-Length", tc.length)
				}
				w.(http.Flusher).Flush()
			}))
			t.Cleanup(upstream.Close)
			gw := newSSETestGateway(t, upstream.URL)
			sessionID, _ := initialize(t, gw, "streamy")
			downstream := httptest.NewServer(gw)
			t.Cleanup(downstream.Close)

			req, err := http.NewRequest(http.MethodPost, downstream.URL+"/mcp/streamy/", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_tool"}}`))
			if err != nil {
				t.Fatal(err)
			}
			authorize(req)
			req.Header.Set("Mcp-Session-Id", sessionID)
			resp, err := downstream.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || len(body) != 0 || (err != nil) != tc.wantReadErr {
				t.Fatalf("HTTP %d body = %q, read error = %v; want HTTP 200 with empty body and read error = %v", resp.StatusCode, body, err, tc.wantReadErr)
			}
		})
	}
}

func TestGateway_SSEResponse_PassiveGETExpiresUnlessDeliveringEvents(t *testing.T) {
	for _, sendEvent := range []bool{false, true} {
		name := "silent"
		if sendEvent {
			name = "event refreshes idle clock"
		}
		t.Run(name, func(t *testing.T) {
			event := "data: " + strings.Repeat("x", 5000) + "\n\n"
			emit := make(chan struct{})
			teardown := make(chan struct{})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					w.Header().Set("Mcp-Session-Id", "upstream-session")
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
				case http.MethodDelete:
					close(teardown)
					w.WriteHeader(http.StatusNoContent)
				case http.MethodGet:
					w.Header().Set("Content-Type", "text/event-stream")
					flusher := w.(http.Flusher)
					flusher.Flush()
					select {
					case <-emit:
						_, _ = io.WriteString(w, event)
						flusher.Flush()
						select {
						case <-teardown:
						case <-r.Context().Done():
						}
					case <-teardown:
					case <-r.Context().Done():
					}
				}
			}))
			t.Cleanup(upstream.Close)
			gw := newSSETestGateway(t, upstream.URL)
			sessionID, _ := initialize(t, gw, "streamy")
			sess, ok := gw.sessions.get(sessionID)
			if !ok {
				t.Fatal("initialized session not found")
			}
			downstream := httptest.NewServer(gw)
			t.Cleanup(downstream.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, downstream.URL+"/mcp/streamy/", nil)
			if err != nil {
				t.Fatal(err)
			}
			authorize(req)
			req.Header.Set("Mcp-Session-Id", sessionID)
			resp, err := downstream.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !isSSEResponse(resp) {
				t.Fatalf("HTTP %d Content-Type %q, want HTTP 200 SSE", resp.StatusCode, resp.Header.Get("Content-Type"))
			}

			expireIdleClock := func() {
				sess.mu.Lock()
				sess.lastActive = time.Now().Add(-gw.sessions.idleTimeout)
				sess.mu.Unlock()
			}
			expireIdleClock()
			if sendEvent {
				close(emit)
				prefix := make([]byte, len("data: "))
				if _, err := io.ReadFull(resp.Body, prefix); err != nil || string(prefix) != "data: " {
					t.Fatalf("event prefix = %q, error = %v", prefix, err)
				}
				sess.mu.Lock()
				lastActive := sess.lastActive
				sess.mu.Unlock()
				if time.Since(lastActive) >= gw.sessions.idleTimeout {
					t.Fatal("event delivery did not refresh the idle clock")
				}
				expireIdleClock()
			}
			gw.sessions.reapIdle(ctx)
			if _, ok := gw.sessions.get(sessionID); ok {
				t.Fatal("passive GET stream prevented idle session expiry")
			}
			select {
			case <-teardown:
			default:
				t.Fatal("reaper did not tear down the upstream session")
			}
		})
	}
}

func TestGateway_UpstreamTimeoutStillBoundsHeadersAndBufferedBodies(t *testing.T) {
	for _, tc := range []struct {
		name, method, contentType string
	}{
		{name: "waiting for headers", method: "tools/call"},
		{name: "buffering JSON", method: "tools/call", contentType: "application/json"},
		{name: "buffering SSE tools/list", method: "tools/list", contentType: "text/event-stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if upstreamRPCMethod(body) == "initialize" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
					return
				}
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
					w.(http.Flusher).Flush()
				}
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			}))
			t.Cleanup(upstream.Close)
			gw := newSSETestGateway(t, upstream.URL)
			gw.client.Timeout = 100 * time.Millisecond
			sessionID, _ := initialize(t, gw, "streamy")

			rec := doWithSession(gw, "streamy", sessionID, `{"jsonrpc":"2.0","id":2,"method":"`+tc.method+`","params":{"name":"slow_tool"}}`)
			if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "context deadline exceeded") {
				t.Fatalf("HTTP %d body = %q; want HTTP 502 for the upstream deadline", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestGateway_SSEResponse_RedactsSecretSplitAcrossChunks(t *testing.T) {
	// A fake AWS-key-shaped string split mid-key across two upstream
	// writes, with no framing in between -- a real chunk boundary
	// splitting one SSE "data:" line's payload partway through, not two
	// separate frames. fakeAWSKeyHead/Tail (built from concatenated
	// pieces, not one contiguous literal -- CONTEXT.md's issue #52
	// precedent) are this repo's dlp-scan-safe way to write a
	// credential-shaped test fixture.
	upstream := newSSEUpstreamServer(t, [][]byte{
		[]byte("data: token=" + fakeAWSKeyHead),
		[]byte(fakeAWSKeyTail + ";done\n\n"),
	}, 30*time.Millisecond)
	t.Cleanup(func() { upstream.Close() })
	gw := newSSETestGateway(t, upstream.URL)

	sessionID, _ := initialize(t, gw, "streamy")
	rec := doWithSession(gw, "streamy", sessionID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tail_log"}}`)

	body := rec.Body.String()
	if strings.Contains(body, fakeAWSKeyHead+fakeAWSKeyTail) {
		t.Fatalf("raw secret leaked in streamed response: %q", body)
	}
	if !strings.Contains(body, "[REDACTED:aws-access-key]") {
		t.Fatalf("expected a structural redaction marker, got %q", body)
	}
}

func TestGateway_NonSSEResponse_StaysFullyBufferedWithContentLength(t *testing.T) {
	// Regression: a non-streaming response through the exact same
	// upstream-capability-aware forward() must still behave exactly like
	// before issue #55 -- one write, a real Content-Length header, no
	// chunked-transfer surprises (issue #55 spec, story 9).
	upstream, _ := newFakeUpstreamServer()
	t.Cleanup(func() { upstream.Close() })
	gw := newHTTPTestGateway(t, upstream.URL)

	sessionID, _ := initialize(t, gw, "jira")

	req := httptest.NewRequest(http.MethodPost, "/mcp/jira/", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_issues"}}`))
	authorize(req)
	req.Header.Set("Mcp-Session-Id", sessionID)
	cw := newCapturingWriter()
	gw.ServeHTTP(cw, req)

	if got := cw.writeCount(); got != 1 {
		t.Fatalf("expected exactly one Write call for a buffered response, got %d", got)
	}
	if cw.header.Get("Content-Length") == "" {
		t.Fatal("expected a Content-Length header on the buffered path, same as before issue #55")
	}
	if metrics.StreamedResponses.Value("jira") != 0 {
		t.Error("a non-SSE response must not be counted as streamed")
	}
}

func TestGateway_NewSSESession_StampsSessionHeaderAndCookieBeforeBody(t *testing.T) {
	upstream := newSSEUpstreamServer(t, [][]byte{[]byte("data: ready\n\n")}, 0)
	t.Cleanup(func() { upstream.Close() })
	gw := newSSETestGateway(t, upstream.URL)

	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp/streamy/", strings.NewReader(body))
	authorize(req)
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("initialize failed: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Mcp-Session-Id") == "" {
		t.Fatal("expected a gateway-minted Mcp-Session-Id header even on a streaming initialize response")
	}
	var sawCookie bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sawCookie = true
		}
	}
	if !sawCookie {
		t.Fatal("expected the mirrored session cookie to be set on a streaming initialize response")
	}
	// The upstream's own Mcp-Session-Id must never reach the client.
	if rec.Header().Get("Mcp-Session-Id") == "sse-upstream-session-1" {
		t.Fatal("leaked the upstream's own session id to the client")
	}
}

func TestGateway_SSEResponse_ExceedsCapIsTruncatedAndAudited(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 64)
	upstream := newSSEUpstreamServer(t, [][]byte{big, big, big, big}, 5*time.Millisecond)
	t.Cleanup(func() { upstream.Close() })
	gw := newSSETestGateway(t, upstream.URL)
	gw.maxStreamBytes = 32 // force the cap well below what the fake upstream sends

	recorder := newFakeAuditRecorder()
	gw.SetAuditRecorder(recorder)

	sessionID, _ := initialize(t, gw, "streamy")
	rec := doWithSession(gw, "streamy", sessionID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tail_log"}}`)

	if len(rec.Body.Bytes()) >= len(big)*4 {
		t.Fatalf("expected the stream to be cut off well before all 4 chunks arrived, got %d bytes", len(rec.Body.Bytes()))
	}
	if metrics.StreamCapExceeded.Value("streamy") == 0 {
		t.Error("expected metrics.StreamCapExceeded to have incremented")
	}

	// The fake upstream serves the same fixed (over-cap) chunk set to
	// every request, including initialize -- so both initialize and
	// tools/call each produce their own "allowed" (pre-forward) and
	// "stream_truncated" pair: 4 records total, not 2. Waiting for only
	// 2 would race, since initialize's own pair alone can already
	// satisfy a count of 2 before tools/call's pair has enqueued.
	records := recorder.waitForCount(t, 4)
	var sawTruncated bool
	for _, r := range records {
		if r.Action == "tools/call:stream_truncated" {
			sawTruncated = true
			if r.Resource != "streamy/tail_log" {
				t.Errorf("expected resource streamy/tail_log, got %q", r.Resource)
			}
		}
	}
	if !sawTruncated {
		t.Fatalf("expected a tools/call:stream_truncated audit record, got %+v", records)
	}
}

func TestGateway_StdioNodeHasNoStreamingCapability(t *testing.T) {
	// stdioUpstreamSession deliberately does not implement
	// streamingRoundTripper -- forward() must fall back to the buffered
	// path unconditionally for stdio nodes (issue #55 spec: scope is
	// HTTP-transport nodes only).
	gw := newStdioTestGateway(t)
	sessionID, _ := initialize(t, gw, "echo")
	rec := doWithSession(gw, "echo", sessionID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected a normal buffered response through a stdio node, got status %d: %s", rec.Code, rec.Body.String())
	}
	if metrics.StreamedResponses.Value("echo") != 0 {
		t.Error("a stdio node's response must never be counted as streamed")
	}
}

// newSSEToolsListUpstreamServer is a real, minimal streamable_http
// MCP-shaped test upstream that answers tools/list with a legal-but-
// unusual response shape: the JSON-RPC result wrapped in a real SSE
// "data:" event, split across two lines, exactly as the MCP streamable_http
// transport spec permits for any request/response pair, not just
// long-running ones. initialize responds as plain JSON, same as
// fakeUpstreamServer.
func newSSEToolsListUpstreamServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)

		if req.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sse-toolslist-upstream-session")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"protocolVersion": "2025-11-25"},
			})
			return
		}

		if req.Method != "tools/list" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
			return
		}

		resultJSON, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": req.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{"name": "search_issues", "description": "search"},
					{"name": "delete_issue", "description": "delete"},
					{"name": "create_issue", "description": "create"},
				},
			},
		})
		// One "data:" line carrying the whole JSON-RPC message -- the
		// shape any real streamable_http server implementation actually
		// sends for a single, synchronous request/response pair.
		// sseEventData's multi-line-join rule (used when a server splits
		// one event's data across several "data:" lines) has its own
		// dedicated unit test at a syntactically safe split point --
		// this fixture doesn't need to exercise that path too.
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: " + string(resultJSON) + "\n\n"))
	}))
}

func TestGateway_SSEToolsListResponse_StillFiltersUnauthorizedTools(t *testing.T) {
	// Regression for a real finding from this issue's own review: an
	// upstream that answers tools/list via SSE (legal under the MCP
	// streamable_http transport) must not bypass policy-based tool
	// filtering just because of that transport choice -- neither by
	// taking the streaming path (forwardStreaming has no filtering at
	// all) nor by reaching filterToolsListResponse with unparseable
	// SSE-framed bytes it would silently pass through unfiltered.
	upstream := newSSEToolsListUpstreamServer(t)
	t.Cleanup(func() { upstream.Close() })
	env := newPolicyTestEnv(t, upstream.URL, "jira-sse")

	token, agentID := env.createAgentAndMintToken(t, "jira-sse")
	g, err := env.store.CreateGroup(context.Background(), "engineering-sse")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if err := env.store.AssignAgentGroup(context.Background(), agentID, g.ID); err != nil {
		t.Fatalf("AssignAgentGroup: %v", err)
	}
	if err := env.store.ReplacePolicies(context.Background(), []store.NewPolicy{
		{GroupID: g.ID, Node: "jira-sse", RuleType: store.PolicyAllow, Methods: []string{"initialize", "tools/list", "tools/call"}, Tools: []string{"search_issues", "create_issue"}},
	}); err != nil {
		t.Fatalf("ReplacePolicies: %v", err)
	}

	sessionID := initializeWithToken(t, env.gw, "jira-sse", token)
	rec := doWithSessionAndToken(env.gw, "jira-sse", sessionID, token,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	if strings.Contains(body, "delete_issue") {
		t.Fatalf("delete_issue must be invisible (unauthorized), even from an SSE-wrapped upstream response: %s", body)
	}
	if !strings.Contains(body, "search_issues") || !strings.Contains(body, "create_issue") {
		t.Fatalf("expected the two authorized tools still present: %s", body)
	}
	if strings.Contains(body, "data:") {
		t.Fatalf("expected SSE framing stripped from the normalized JSON response, got %s", body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json (normalized away from the upstream's SSE framing)", ct)
	}
}

func TestGateway_ToolsListNeverTakesStreamingPath(t *testing.T) {
	// Even when an upstream answers tools/list via SSE, forward() must
	// route it to the buffered path -- forwardStreaming has no tool-
	// filtering step at all, so it must never be reached for this
	// method (issue #55 review finding).
	upstream := newSSEToolsListUpstreamServer(t)
	t.Cleanup(func() { upstream.Close() })
	env := newPolicyTestEnv(t, upstream.URL, "jira-sse-2")
	env.gw.policy = policy.AllowAll{}

	token, _ := env.createAgentAndMintToken(t, "jira-sse-2")
	sessionID := initializeWithToken(t, env.gw, "jira-sse-2", token)
	rec := doWithSessionAndToken(env.gw, "jira-sse-2", sessionID, token,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
	if metrics.StreamedResponses.Value("jira-sse-2") != 0 {
		t.Error("tools/list must never be counted as streamed, regardless of the upstream's Content-Type")
	}
}

func TestSSEEventData(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "single data line, with the SSE-conventional space after the colon",
			body: `data: {"a":1}` + "\n\n",
			want: `{"a":1}`,
		},
		{
			name: "single data line, no space (also legal SSE)",
			body: `data:{"a":1}` + "\n\n",
			want: `{"a":1}`,
		},
		{
			// Split at a syntactically safe boundary (right after the
			// comma) -- exactly the shape a real server splitting one
			// event across multiple lines would produce; the joined
			// result must still be valid JSON.
			name: "split across two data lines at a safe boundary, joined with a newline",
			body: `data: {"a":1,` + "\n" + `data: "b":2}` + "\n\n",
			want: `{"a":1,` + "\n" + `"b":2}`,
		},
		{
			name: "not SSE-framed at all -- returned unchanged",
			body: `{"a":1}`,
			want: `{"a":1}`,
		},
		{
			name: "CRLF line endings",
			body: "data: {\"a\":1}\r\n\r\n",
			want: `{"a":1}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(sseEventData([]byte(tc.body)))
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
