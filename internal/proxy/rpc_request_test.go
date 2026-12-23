package proxy

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestGateway_ValidatesRPCRequestKeysBeforeForwarding(t *testing.T) {
	var forwarded atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "upstream-session")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(upstream.Close)
	gw := newHTTPTestGateway(t, upstream.URL)
	sessionID, _ := initialize(t, gw, "jira")

	for _, tc := range []struct {
		name   string
		body   string
		status int
	}{
		{"canonical tool call", `{"method":"tools/call","params":{"name":"lookup","arguments":{"DisplayName":"test"}}}`, 200},
		{"case-sensitive tool arguments", `{"method":"tools/call","params":{"name":"lookup","arguments":{"a":1,"A":2}}}`, 200},
		{"RPC response", `{"jsonrpc":"2.0","id":1,"result":{}}`, 200},
		{"empty body", "", 200},
		{"method casing", `{"Method":"ping"}`, 400},
		{"method casing collision", `{"method":"ping","METHOD":"ping"}`, 400},
		{"params casing", `{"method":"ping","PARAMS":{}}`, 400},
		{"params casing collision", `{"method":"ping","params":{},"Params":{}}`, 400},
		{"name casing", `{"method":"tools/call","params":{"NAME":"lookup"}}`, 400},
		{"name casing collision", `{"method":"tools/call","params":{"name":"lookup","Name":"lookup"}}`, 400},
		{"arguments casing", `{"method":"tools/call","params":{"name":"lookup","Arguments":{}}}`, 400},
		{"arguments casing collision", `{"method":"tools/call","params":{"name":"lookup","arguments":{},"ARGUMENTS":{}}}`, 400},
		{"duplicate method", `{"method":"ping","method":"ping"}`, 400},
		{"duplicate params", `{"method":"ping","params":{},"params":{}}`, 400},
		{"duplicate name", `{"method":"tools/call","params":{"name":"lookup","name":"lookup"}}`, 400},
		{"duplicate arguments", `{"method":"tools/call","params":{"name":"lookup","arguments":{},"arguments":{}}}`, 400},
		{"escaped duplicate", `{"method":"ping","m\u0065thod":"ping"}`, 400},
		{"Unicode case variant", `{"method":"ping","paramſ":{}}`, 400},
		{"case-sensitive nested arguments", `{"method":"tools/call","params":{"name":"lookup","arguments":{"items":[{"id":1,"ID":1}]}}}`, 200},
		{"exact duplicate argument key", `{"method":"tools/call","params":{"name":"lookup","arguments":{"items":[{"id":1,"id":1}]}}}`, 400},
		{"malformed object", `{"method":"ping"`, 400},
		{"trailing value", `{"method":"ping"} {}`, 400},
		{"non-object batch", `[{"method":"ping"}]`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := forwarded.Load()
			rec := doWithSession(gw, "jira", sessionID, tc.body)
			if rec.Code != tc.status {
				t.Errorf("HTTP %d, want %d", rec.Code, tc.status)
			}
			if reachedUpstream := forwarded.Load() != before; reachedUpstream != (tc.status == http.StatusOK) {
				t.Errorf("forwarded = %t, want %t", reachedUpstream, tc.status == http.StatusOK)
			}
		})
	}
}
