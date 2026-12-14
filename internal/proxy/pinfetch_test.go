package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGateway_FetchToolsForPin(t *testing.T) {
	upstream, _ := newFakeUpstreamServer()
	t.Cleanup(func() { upstream.Close() })
	gw := newHTTPTestGateway(t, upstream.URL)

	tools, err := gw.FetchToolsForPin(context.Background(), "jira")
	if err != nil {
		t.Fatalf("FetchToolsForPin: %v", err)
	}

	names := make(map[string]bool, len(tools))
	for _, tl := range tools {
		names[tl.Name] = true
	}
	for _, want := range []string{"search_issues", "delete_issue", "create_issue"} {
		if !names[want] {
			t.Fatalf("FetchToolsForPin result %v missing %q", tools, want)
		}
	}
}

func TestGateway_FetchToolsForPin_UnknownNode(t *testing.T) {
	upstream, _ := newFakeUpstreamServer()
	t.Cleanup(func() { upstream.Close() })
	gw := newHTTPTestGateway(t, upstream.URL)

	if _, err := gw.FetchToolsForPin(context.Background(), "does-not-exist"); err == nil {
		t.Fatal("FetchToolsForPin for an unconfigured node: got nil error, want non-nil")
	}
}

// A spec-compliant streamable_http server rejects requests that don't accept
// both JSON and SSE, and may answer as one SSE event. The pin fetcher must cope
// with both, or rug-pull protection silently never works for HTTP nodes.
func TestGateway_FetchToolsForPin_StrictSSEUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acc := r.Header.Get("Accept")
		if !strings.Contains(acc, "application/json") || !strings.Contains(acc, "text/event-stream") {
			http.Error(w, "Accept must contain both 'application/json' and 'text/event-stream'", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		if strings.Contains(string(body), `"tools/list"`) {
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"get_weather\",\"description\":\"d\",\"inputSchema\":{\"type\":\"object\"}}]}}\n\n")
			return
		}
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")
	}))
	t.Cleanup(upstream.Close)
	gw := newHTTPTestGateway(t, upstream.URL)

	tools, err := gw.FetchToolsForPin(context.Background(), "jira")
	if err != nil {
		t.Fatalf("FetchToolsForPin against a strict SSE upstream: %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "get_weather" {
		t.Fatalf("tools = %v, want [get_weather]", tools)
	}
}
