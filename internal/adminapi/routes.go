package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/SpiderCob/spidercob-gateway/internal/adminmcp"
	"github.com/SpiderCob/spidercob-gateway/internal/audit"
	"github.com/SpiderCob/spidercob-gateway/internal/config"
	"github.com/SpiderCob/spidercob-gateway/internal/identity"
	"github.com/SpiderCob/spidercob-gateway/internal/store"
	"github.com/SpiderCob/spidercob-gateway/internal/uisession"
)

// HumanSessionHeader carries the acting human's own spider-snoop session
// token on every /admin/* request -- deliberately not Authorization,
// which is already spoken for by the service-to-service NHI token (issue
// #13: both checks are independent and both required, see Gate).
const HumanSessionHeader = "X-Spidercob-Admin-Session"

// AdminClaims is the subset of a validated admin-audience token's claims
// this package needs. Defined here, not in internal/authserver, so this
// package's dependency surface stays minimal -- mirrors internal/proxy's
// AuthClaims/TokenValidator pattern exactly.
type AdminClaims struct {
	Subject string // sub: "agent:<client_id>" of the calling NHI
}

// AdminTokenValidator is what adminapi needs from an authserver: given an
// admin-audience bearer token, either the validated NHI principal or an
// error. main.go is the only place that needs to know an
// *authserver.AuthServer actually implements this.
type AdminTokenValidator interface {
	ValidateAdminAccessToken(token string) (AdminClaims, error)
}

// adminIdentityCtxKey is the context key the Gate stamps a successfully-
// authenticated request's dual identity under, for logging.
type adminIdentityCtxKey struct{}

type adminIdentity struct {
	nhiSubject    string
	humanUsername string
	humanRole     string
}

// Config is AdminAPI's construction input. All five fields are
// required -- New fails loudly rather than building a partially-wired
// API that would panic on first use.
type Config struct {
	Store        store.Store
	Identity     *identity.Service
	Authn        AdminTokenValidator
	Introspector SpiderSnoopIntrospector
	// UISessions backs the browser-facing /admin/ui/session endpoints
	// (issue #17) -- a strictly additive credential shape alongside
	// Authn/Introspector's existing service-to-service dual-trust gate,
	// not a replacement for it. See internal/uisession's package doc.
	UISessions *uisession.Registry
	// MCPSessions backs GET/DELETE /admin/sessions (issue #35,
	// kill-session) -- deliberately distinct from UISessions: this is the
	// gateway's live, traffic-facing MCP session state, not the browser
	// admin-UI login concept.
	MCPSessions MCPSessionManager
	// LocalAdmin backs the standalone (no spider-snoop) admin login path
	// (issue #43) -- nil in spider-snoop-integrated mode (or when
	// neither admin-auth mode is configured), an optional field. When
	// set, POST /admin/ui/session additionally accepts a
	// username/password pair instead of a spider-snoop token, and
	// GET /admin/ui/auth-mode reports "local" instead of "spider_snoop".
	LocalAdmin LocalAdminAuthenticator
	// NodeRegistrar backs live node registration (issue #57, hot-reload)
	// -- also optional, same "start permissive, the composition root
	// opts a real backend in once its dependencies exist" posture
	// internal/proxy's SetPolicy/SetPinRegistry/SetAuditRecorder already
	// take. Nil means createNode/deleteNode fall back to exactly
	// today's behavior: the store write succeeds, but the node needs a
	// restart before it's actually reachable -- no live-apply attempted
	// at all, not a silently-failing one.
	NodeRegistrar NodeRegistrar
}

// AdminAPI serves the gateway's HTTP admin surface (issue #13).
type AdminAPI struct {
	store         store.Store
	identity      *identity.Service
	authn         AdminTokenValidator
	introspector  SpiderSnoopIntrospector
	uiSessions    *uisession.Registry
	mcpSessions   MCPSessionManager
	localAdmin    LocalAdminAuthenticator
	nodeRegistrar NodeRegistrar
}

// New builds an AdminAPI from cfg.
func New(cfg Config) (*AdminAPI, error) {
	if cfg.Store == nil || cfg.Identity == nil || cfg.Authn == nil || cfg.Introspector == nil || cfg.UISessions == nil || cfg.MCPSessions == nil {
		return nil, fmt.Errorf("adminapi: Store, Identity, Authn, Introspector, UISessions, and MCPSessions are all required")
	}
	return &AdminAPI{
		store:         cfg.Store,
		identity:      cfg.Identity,
		authn:         cfg.Authn,
		introspector:  cfg.Introspector,
		uiSessions:    cfg.UISessions,
		mcpSessions:   cfg.MCPSessions,
		localAdmin:    cfg.LocalAdmin,
		nodeRegistrar: cfg.NodeRegistrar,
	}, nil
}

// Routes returns every /admin/* endpoint this package serves. Uses Go's
// method- and path-parameter-aware ServeMux patterns (Go 1.22+) --
// genuinely path-parameterized REST routes (a group name, a client_id, a
// membership type+identifier), unlike this repo's other handlers, which
// are either fixed paths or do their own prefix-stripping because they
// never needed more than that.
func (a *AdminAPI) Routes() http.Handler {
	mux := http.NewServeMux()
	// Every resource family the admin UI talks to accepts either
	// credential shape (issue #17: gateBrowserOrService) -- agents,
	// groups, and policies from issue #17 itself, nodes joining them in
	// issue #19.
	mux.HandleFunc("GET /admin/agents", a.gateBrowserOrService(a.listAgents))
	mux.HandleFunc("POST /admin/agents", a.gateBrowserOrService(a.createAgent))
	mux.HandleFunc("DELETE /admin/agents/{client_id}", a.gateBrowserOrService(a.revokeAgent))

	// Proxies (issue #63, design.md §10) -- same dual-trust gate as
	// agents from the start, same reasoning: a proxy's client_id/secret
	// is exactly as sensitive as an agent's.
	mux.HandleFunc("GET /admin/proxies", a.gateBrowserOrService(a.listProxies))
	mux.HandleFunc("POST /admin/proxies", a.gateBrowserOrService(a.createProxy))
	mux.HandleFunc("DELETE /admin/proxies/{client_id}", a.gateBrowserOrService(a.revokeProxy))

	mux.HandleFunc("GET /admin/groups", a.gateBrowserOrService(a.listGroups))
	mux.HandleFunc("POST /admin/groups", a.gateBrowserOrService(a.createGroup))
	mux.HandleFunc("DELETE /admin/groups/{name}", a.gateBrowserOrService(a.deleteGroup))
	mux.HandleFunc("POST /admin/groups/{name}/members", a.gateBrowserOrService(a.addGroupMember))
	mux.HandleFunc("DELETE /admin/groups/{name}/members/{type}/{identifier}", a.gateBrowserOrService(a.removeGroupMember))

	mux.HandleFunc("GET /admin/policies", a.gateBrowserOrService(a.listPolicies))
	mux.HandleFunc("PUT /admin/policies", a.gateBrowserOrService(a.replacePolicies))

	// Nodes joined agents/groups/policies on the cookie path in issue #19
	// -- previously service-to-service only (issue #15/#17).
	mux.HandleFunc("GET /admin/nodes", a.gateBrowserOrService(a.listNodes))
	mux.HandleFunc("POST /admin/nodes", a.gateBrowserOrService(a.createNode))
	mux.HandleFunc("DELETE /admin/nodes/{name}", a.gateBrowserOrService(a.deleteNode))

	// Audit (issue #25) accepts both credential shapes from the start --
	// unlike nodes, there's no dual-trust reason to restrict a
	// read-only viewing endpoint to service-to-service callers only at
	// launch, since the admin UI's Audit screen needs the cookie path
	// to work immediately.
	mux.HandleFunc("GET /admin/audit", a.gateBrowserOrService(a.listAudit))

	// Sessions (issue #35, kill-session): a live, traffic-facing view --
	// not stored, read straight from the running gateway process --
	// so both routes accept either credential shape from the start, same
	// reasoning Audit's own read-heavy endpoint already established.
	mux.HandleFunc("GET /admin/sessions", a.gateBrowserOrService(a.listSessions))
	mux.HandleFunc("DELETE /admin/sessions/{id}", a.gateBrowserOrService(a.killSession))

	// UI session lifecycle (issue #17) -- these three are the login/
	// whoami/logout surface itself, so none of them sit behind either
	// gate: createUISession *establishes* trust from a fresh spider-
	// snoop session token, and get/deleteUISession check the cookie
	// directly, the same live-introspection logic gateBrowserOrService
	// reuses for every other browser-facing request.
	mux.HandleFunc("POST /admin/ui/session", a.createUISession)
	mux.HandleFunc("GET /admin/ui/session", a.getUISession)
	mux.HandleFunc("DELETE /admin/ui/session", a.deleteUISession)
	// auth-mode (issue #43) tells the Login screen which credential shape
	// this deployment actually accepts, before it renders anything --
	// unauthenticated, same as the session endpoints just above.
	mux.HandleFunc("GET /admin/ui/auth-mode", a.getAuthMode)
	return mux
}

// gate composes both of issue #13's independent trust checks, fail-
// static throughout: an NHI-token error, a missing/empty human-session
// header, an introspection error, or a non-admin role all deny. Neither
// check alone is sufficient -- both must pass before next runs.
func (a *AdminAPI) gate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nhiToken, ok := bearerToken(r)
		if !ok {
			writeAdminError(w, http.StatusUnauthorized, "missing or malformed Authorization header")
			return
		}
		claims, err := a.authn.ValidateAdminAccessToken(nhiToken)
		if err != nil {
			writeAdminError(w, http.StatusUnauthorized, "invalid admin token")
			return
		}

		humanToken := r.Header.Get(HumanSessionHeader)
		if humanToken == "" {
			writeAdminError(w, http.StatusUnauthorized, "missing "+HumanSessionHeader+" header")
			return
		}
		result, err := a.introspector.Introspect(r.Context(), humanToken)
		if err != nil {
			if errors.Is(err, ErrInvalidSession) {
				// spider-snoop explicitly rejected this human token -- a
				// client auth failure, not a service outage.
				writeAdminError(w, http.StatusUnauthorized, "invalid or expired admin session")
				return
			}
			// Fail closed on any other introspection error (spider-snoop
			// unreachable, timed out, or returned something unexpected)
			// -- never treat "we couldn't check" as "it's fine."
			writeAdminError(w, http.StatusServiceUnavailable, "failed to verify admin session")
			return
		}
		if !isAdminRole(result.Role) {
			writeAdminError(w, http.StatusForbidden, "session does not have admin access")
			return
		}

		ident := adminIdentity{nhiSubject: claims.Subject, humanUsername: result.Username, humanRole: result.Role}
		next(w, r.WithContext(context.WithValue(r.Context(), adminIdentityCtxKey{}, ident)))
	}
}

// gateBrowserOrService additionally accepts a valid UI session cookie
// (issue #17; extended to /admin/nodes in issue #19, its last holdout)
// as an alternative to the NHI-token-plus-header pair -- strictly
// additive: the underlying dual-trust gate is completely unmodified. A
// cookie is tried first only if one is actually present; a missing,
// unknown, or aged-out cookie falls through to the ordinary gate
// rather than failing immediately -- a stale leftover cookie sitting
// alongside a still-valid NHI token (a service-to-service caller
// happens to also carry one) must not become a hard failure, and a
// request with no cookie at all must see exactly the same
// errors/status codes gate already produces, unchanged from issue
// #13/#15.
func (a *AdminAPI) gateBrowserOrService(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := r.Cookie(UISessionCookieName); err == nil {
			if ident, ok := a.checkUISessionCookie(r); ok {
				next(w, r.WithContext(context.WithValue(r.Context(), adminIdentityCtxKey{}, ident)))
				return
			}
			if r.Header.Get("Authorization") == "" {
				// A browser caller (no NHI bearer token at all): an
				// invalid/expired UI-session cookie is the whole story,
				// so say so directly instead of falling through to the
				// service-to-service gate, whose "missing or malformed
				// Authorization header" message would misdescribe what's
				// actually wrong here.
				writeAdminError(w, http.StatusUnauthorized, "invalid or expired UI session")
				return
			}
			// An Authorization header is present too -- this may be a
			// service-to-service caller that also happens to carry a
			// stale leftover cookie; fall through to the ordinary gate
			// rather than failing on the cookie alone.
		}
		a.gate(next)(w, r)
	}
}

// bearerToken extracts the token from the request's Authorization header.
// It accepts exactly what internal/proxy's parser accepts (RFC 7235 §2.1 /
// RFC 6750): a case-insensitive "Bearer" scheme, then one or more spaces or
// tabs, then the token. Kept as an independent copy rather than a shared
// import because the two sit on different trust boundaries -- if one changes,
// change the other and its table test.
func bearerToken(r *http.Request) (string, bool) {
	authz := r.Header.Get("Authorization")
	const scheme = "bearer"
	if len(authz) <= len(scheme) || !strings.EqualFold(authz[:len(scheme)], scheme) {
		return "", false
	}
	switch authz[len(scheme)] {
	case ' ', '\t':
	default:
		return "", false
	}
	token := strings.TrimSpace(authz[len(scheme)+1:])
	if token == "" {
		return "", false
	}
	return token, true
}

// logAdminAction records every successful admin mutation with both
// halves of the request's identity (story 22) -- a live slog line as
// before, plus (issue #23) a real, persisted, hash-chained
// audit_log row via store.AppendAuditRecord. A store failure here is
// logged but deliberately never fails the request: the mutation
// already succeeded, and a failure to additionally audit-log it
// shouldn't roll back or 500 an otherwise-successful operation (the
// same posture a logging failure anywhere else in this codebase
// already takes).
func (a *AdminAPI) logAdminAction(r *http.Request, action, resource string) {
	ident, _ := r.Context().Value(adminIdentityCtxKey{}).(adminIdentity)
	slog.Info("admin action",
		"nhi_subject", ident.nhiSubject,
		"admin_username", ident.humanUsername,
		"admin_role", ident.humanRole,
		"action", action, "resource", resource)

	rec := audit.Record{
		Timestamp:          time.Now(),
		ActorNHISubject:    ident.nhiSubject,
		ActorHumanUsername: ident.humanUsername,
		ActorHumanRole:     ident.humanRole,
		Action:             action,
		Resource:           resource,
	}
	if _, err := a.store.AppendAuditRecord(r.Context(), rec); err != nil {
		slog.Error("failed to append audit record", "action", action, "resource", resource, "err", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAdminError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"code": status, "message": message},
	})
}

// --- Agents ---

type agentResponse struct {
	ClientID  string  `json:"client_id"`
	Name      string  `json:"name"`
	CreatedAt string  `json:"created_at"`
	RevokedAt *string `json:"revoked_at,omitempty"`
}

func toAgentResponse(a store.Agent) agentResponse {
	resp := agentResponse{ClientID: a.ClientID, Name: a.Name, CreatedAt: a.CreatedAt.Format(time.RFC3339)}
	if a.RevokedAt != nil {
		s := a.RevokedAt.Format(time.RFC3339)
		resp.RevokedAt = &s
	}
	return resp
}

func (a *AdminAPI) listAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := a.store.ListAgents(r.Context())
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to list agents")
		return
	}
	out := make([]agentResponse, 0, len(agents))
	for _, ag := range agents {
		out = append(out, toAgentResponse(ag))
	}
	writeJSON(w, http.StatusOK, out)
}

type createAgentRequest struct {
	Name string `json:"name"`
}

type createAgentResponse struct {
	ClientID string `json:"client_id"`
	// Secret is returned exactly once, the same contract
	// identity.Service.CreateAgent already documents -- only its hash is
	// ever persisted, so it cannot be recovered later, only rotated
	// (create a new agent).
	Secret string `json:"secret"`
	Name   string `json:"name"`
}

func (a *AdminAPI) createAgent(w http.ResponseWriter, r *http.Request) {
	var req createAgentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeAdminError(w, http.StatusBadRequest, "name is required")
		return
	}
	agent, secret, err := a.identity.CreateAgent(r.Context(), req.Name)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to create agent")
		return
	}
	a.logAdminAction(r, "create_agent", agent.ClientID)
	writeJSON(w, http.StatusCreated, createAgentResponse{ClientID: agent.ClientID, Secret: secret, Name: agent.Name})
}

func (a *AdminAPI) revokeAgent(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("client_id")
	if err := a.store.RevokeAgent(r.Context(), clientID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "agent not found")
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "failed to revoke agent")
		return
	}
	a.logAdminAction(r, "revoke_agent", clientID)
	w.WriteHeader(http.StatusNoContent)
}

// --- Proxies (issue #63, design.md §10) ---
//
// listProxies/createProxy/revokeProxy are the Proxy-table twins of the
// three Agent handlers just above -- identical shape, identical
// gateBrowserOrService gating, identical "secret returned exactly once"
// contract. A proxy is a self-hosted fleet control plane's other
// principal kind: a data-plane gateway instance pairing to pull/receive
// policy in a later phase, never a tools/call-ing NHI, hence a separate
// type/table/endpoint family rather than folding into Agent.

type proxyResponse struct {
	ClientID  string  `json:"client_id"`
	Name      string  `json:"name"`
	CreatedAt string  `json:"created_at"`
	RevokedAt *string `json:"revoked_at,omitempty"`
}

func toProxyResponse(p store.Proxy) proxyResponse {
	resp := proxyResponse{ClientID: p.ClientID, Name: p.Name, CreatedAt: p.CreatedAt.Format(time.RFC3339)}
	if p.RevokedAt != nil {
		s := p.RevokedAt.Format(time.RFC3339)
		resp.RevokedAt = &s
	}
	return resp
}

func (a *AdminAPI) listProxies(w http.ResponseWriter, r *http.Request) {
	proxies, err := a.store.ListProxies(r.Context())
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to list proxies")
		return
	}
	out := make([]proxyResponse, 0, len(proxies))
	for _, p := range proxies {
		out = append(out, toProxyResponse(p))
	}
	writeJSON(w, http.StatusOK, out)
}

type createProxyRequest struct {
	Name string `json:"name"`
}

type createProxyResponse struct {
	ClientID string `json:"client_id"`
	// Secret is returned exactly once, the same contract
	// identity.Service.CreateProxy already documents.
	Secret string `json:"secret"`
	Name   string `json:"name"`
}

func (a *AdminAPI) createProxy(w http.ResponseWriter, r *http.Request) {
	var req createProxyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeAdminError(w, http.StatusBadRequest, "name is required")
		return
	}
	proxy, secret, err := a.identity.CreateProxy(r.Context(), req.Name)
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to create proxy")
		return
	}
	a.logAdminAction(r, "create_proxy", proxy.ClientID)
	writeJSON(w, http.StatusCreated, createProxyResponse{ClientID: proxy.ClientID, Secret: secret, Name: proxy.Name})
}

func (a *AdminAPI) revokeProxy(w http.ResponseWriter, r *http.Request) {
	clientID := r.PathValue("client_id")
	if err := a.store.RevokeProxy(r.Context(), clientID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAdminError(w, http.StatusNotFound, "proxy not found")
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "failed to revoke proxy")
		return
	}
	a.logAdminAction(r, "revoke_proxy", clientID)
	w.WriteHeader(http.StatusNoContent)
}

// --- Groups ---

type groupResponse struct {
	Name string `json:"name"`
}

func (a *AdminAPI) listGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := a.store.ListGroups(r.Context())
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to list groups")
		return
	}
	out := make([]groupResponse, 0, len(groups))
	for _, g := range groups {
		out = append(out, groupResponse{Name: g.Name})
	}
	writeJSON(w, http.StatusOK, out)
}

type createGroupRequest struct {
	Name string `json:"name"`
}

func (a *AdminAPI) createGroup(w http.ResponseWriter, r *http.Request) {
	var req createGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeAdminError(w, http.StatusBadRequest, "name is required")
		return
	}
	g, err := a.store.CreateGroup(r.Context(), req.Name)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeAdminError(w, http.StatusConflict, "group already exists")
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "failed to create group")
		return
	}
	a.logAdminAction(r, "create_group", g.Name)
	writeJSON(w, http.StatusCreated, groupResponse{Name: g.Name})
}

func (a *AdminAPI) deleteGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := a.store.DeleteGroup(r.Context(), name); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeAdminError(w, http.StatusNotFound, "group not found")
		case errors.Is(err, store.ErrConflict):
			writeAdminError(w, http.StatusConflict, "group is still referenced by one or more policies")
		default:
			writeAdminError(w, http.StatusInternalServerError, "failed to delete group")
		}
		return
	}
	a.logAdminAction(r, "delete_group", name)
	w.WriteHeader(http.StatusNoContent)
}

// groupMemberRequest identifies a member by username (Type "user") or
// client_id (Type "agent") -- an external caller naturally knows those,
// not the store's internal numeric IDs.
type groupMemberRequest struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
}

func (a *AdminAPI) resolveMemberID(ctx context.Context, memberType, identifier string) (id int64, err error) {
	switch memberType {
	case "user":
		u, err := a.store.GetUserByUsername(ctx, identifier)
		if err != nil {
			return 0, err
		}
		return u.ID, nil
	case "agent":
		ag, err := a.store.GetAgentByClientID(ctx, identifier)
		if err != nil {
			return 0, err
		}
		return ag.ID, nil
	default:
		return 0, fmt.Errorf(`type must be "user" or "agent", got %q`, memberType)
	}
}

func (a *AdminAPI) addGroupMember(w http.ResponseWriter, r *http.Request) {
	groupName := r.PathValue("name")
	g, err := a.store.GetGroupByName(r.Context(), groupName)
	if err != nil {
		writeAdminError(w, http.StatusNotFound, "group not found")
		return
	}
	var req groupMemberRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	memberID, err := a.resolveMemberID(r.Context(), req.Type, req.Identifier)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "unknown or invalid member: "+err.Error())
		return
	}
	switch req.Type {
	case "user":
		err = a.store.AssignUserGroup(r.Context(), memberID, g.ID)
	case "agent":
		err = a.store.AssignAgentGroup(r.Context(), memberID, g.ID)
	}
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to assign group membership")
		return
	}
	a.logAdminAction(r, "add_group_member", fmt.Sprintf("%s:%s:%s", groupName, req.Type, req.Identifier))
	w.WriteHeader(http.StatusNoContent)
}

func (a *AdminAPI) removeGroupMember(w http.ResponseWriter, r *http.Request) {
	groupName := r.PathValue("name")
	memberType := r.PathValue("type")
	identifier := r.PathValue("identifier")

	g, err := a.store.GetGroupByName(r.Context(), groupName)
	if err != nil {
		writeAdminError(w, http.StatusNotFound, "group not found")
		return
	}
	memberID, err := a.resolveMemberID(r.Context(), memberType, identifier)
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, "unknown or invalid member: "+err.Error())
		return
	}
	switch memberType {
	case "user":
		err = a.store.RemoveUserGroup(r.Context(), memberID, g.ID)
	case "agent":
		err = a.store.RemoveAgentGroup(r.Context(), memberID, g.ID)
	}
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to remove group membership")
		return
	}
	a.logAdminAction(r, "remove_group_member", fmt.Sprintf("%s:%s:%s", groupName, memberType, identifier))
	w.WriteHeader(http.StatusNoContent)
}

// --- Policies ---

type policyRuleRequest struct {
	Group                  string   `json:"group"`
	Node                   string   `json:"node"`
	RuleType               string   `json:"rule_type"`
	Methods                []string `json:"methods,omitempty"`
	Tools                  []string `json:"tools,omitempty"`
	RateLimitMaxCalls      *int     `json:"rate_limit_max_calls,omitempty"`
	RateLimitWindowSeconds *int     `json:"rate_limit_window_seconds,omitempty"`
	BlockOnScanFlag        bool     `json:"block_on_scan_flag,omitempty"`
}

type policyRuleResponse struct {
	Group                  string   `json:"group"`
	Node                   string   `json:"node"`
	RuleType               string   `json:"rule_type"`
	Methods                []string `json:"methods,omitempty"`
	Tools                  []string `json:"tools,omitempty"`
	RateLimitMaxCalls      *int     `json:"rate_limit_max_calls,omitempty"`
	RateLimitWindowSeconds *int     `json:"rate_limit_window_seconds,omitempty"`
	BlockOnScanFlag        bool     `json:"block_on_scan_flag,omitempty"`
}

func (a *AdminAPI) listPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := a.store.AllPolicies(r.Context())
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to list policies")
		return
	}
	groups, err := a.store.ListGroups(r.Context())
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to resolve group names")
		return
	}
	groupNames := make(map[int64]string, len(groups))
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}

	out := make([]policyRuleResponse, 0, len(policies))
	for _, p := range policies {
		out = append(out, policyRuleResponse{
			Group: groupNames[p.GroupID], Node: p.Node, RuleType: string(p.RuleType),
			Methods: p.Methods, Tools: p.Tools,
			RateLimitMaxCalls: p.RateLimitMaxCalls, RateLimitWindowSeconds: p.RateLimitWindowSeconds,
			BlockOnScanFlag: p.BlockOnScanFlag,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// replacePolicies reuses store.ReplacePolicies's exact semantics (issue
// #7) -- a full replace, not an incremental diff, the same idempotency
// strategy config.Policies bootstrap already relies on. This is now a
// second caller of that same store method, not a second policy-
// application code path.
func (a *AdminAPI) replacePolicies(w http.ResponseWriter, r *http.Request) {
	var reqs []policyRuleRequest
	if err := json.NewDecoder(r.Body).Decode(&reqs); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	newPolicies := make([]store.NewPolicy, 0, len(reqs))
	for _, pr := range reqs {
		if pr.Group == "" || pr.Node == "" {
			writeAdminError(w, http.StatusBadRequest, "each policy needs group and node")
			return
		}
		if pr.RuleType != "allow" && pr.RuleType != "deny" {
			writeAdminError(w, http.StatusBadRequest, `rule_type must be "allow" or "deny"`)
			return
		}
		g, err := a.store.GetGroupByName(r.Context(), pr.Group)
		if err != nil {
			writeAdminError(w, http.StatusBadRequest, "unknown group: "+pr.Group)
			return
		}
		newPolicies = append(newPolicies, store.NewPolicy{
			GroupID: g.ID, Node: pr.Node, RuleType: store.PolicyRuleType(pr.RuleType),
			Methods: pr.Methods, Tools: pr.Tools,
			RateLimitMaxCalls: pr.RateLimitMaxCalls, RateLimitWindowSeconds: pr.RateLimitWindowSeconds,
			BlockOnScanFlag: pr.BlockOnScanFlag,
		})
	}

	if err := a.store.ReplacePolicies(r.Context(), newPolicies); err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to replace policies")
		return
	}
	a.logAdminAction(r, "replace_policies", fmt.Sprintf("%d rules", len(newPolicies)))
	w.WriteHeader(http.StatusNoContent)
}

// --- Nodes (issue #15) ---

type nodeResponse struct {
	Name                      string   `json:"name"`
	Transport                 string   `json:"transport"`
	UpstreamURL               *string  `json:"upstream_url,omitempty"`
	Command                   *string  `json:"command,omitempty"`
	Args                      []string `json:"args,omitempty"`
	PinRefreshIntervalSeconds *int     `json:"pin_refresh_interval_seconds,omitempty"`
	Source                    string   `json:"source"`
	CreatedAt                 string   `json:"created_at"`
}

func toNodeResponse(n store.Node) nodeResponse {
	return nodeResponse{
		Name: n.Name, Transport: n.Transport, UpstreamURL: n.UpstreamURL, Command: n.Command,
		Args: n.Args, PinRefreshIntervalSeconds: n.PinRefreshIntervalSeconds, Source: n.Source,
		CreatedAt: n.CreatedAt.Format(time.RFC3339),
	}
}

func (a *AdminAPI) listNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := a.store.ListNodes(r.Context())
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to list nodes")
		return
	}
	out := make([]nodeResponse, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, toNodeResponse(n))
	}
	writeJSON(w, http.StatusOK, out)
}

type createNodeRequest struct {
	Name                      string   `json:"name"`
	Transport                 string   `json:"transport,omitempty"`
	UpstreamURL               string   `json:"upstream_url,omitempty"`
	Command                   string   `json:"command,omitempty"`
	Args                      []string `json:"args,omitempty"`
	PinRefreshIntervalSeconds int      `json:"pin_refresh_interval_seconds,omitempty"`
}

// createNode reuses config.ValidateNode -- the exact per-transport
// validation config.Load already enforces for config.json-declared
// nodes, so the two entry points can never silently diverge on what
// counts as a valid node (story 10). Always creates a "admin"-sourced
// row; the store write is the authoritative record, applied first. If a
// NodeRegistrar is wired in (issue #57, hot-reload), the node is also
// applied live to the already-running gateway -- routable and mintable
// immediately, no restart -- but a live-apply failure only logs
// (slog.Error, naming the node), it never turns this already-succeeded
// store write into a failed request: the store is still correct, and a
// restart remains a safe fallback for this one node, same "store
// succeeded, live-apply is best-effort" posture logAdminAction's audit
// write already takes. A nil NodeRegistrar (not wired in this
// deployment/test) skips live-apply entirely -- exactly today's
// restart-required behavior, not a silently-failing one.
//
// Rejects the reserved spidercob-admin name outright, before any store
// write (issue #59 review finding, security-critical): without this,
// the store write here would still succeed (spidercob-admin is never a
// store row, only a live in-process g.nodes entry, so there's no unique-
// constraint conflict) even though live-apply would correctly fail --
// and a subsequent DELETE of that now-admin-sourced row would pass
// deleteNode's Source==NodeSourceConfig-only guard and reach
// NodeRegistrar.RemoveNode, which (absent proxy.Gateway's own defense-
// in-depth check) would tear down the live spidercob-admin routing
// entry: an ordinary node-admin caller DoS-ing the gateway's own admin
// MCP surface via two permitted REST calls, no restart-required. This
// check closes it at the source; proxy.Gateway.RemoveNode's own refusal
// (issue #59, node_registry.go) is the second, independent layer.
func (a *AdminAPI) createNode(w http.ResponseWriter, r *http.Request) {
	var req createNodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAdminError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == adminmcp.ServerName {
		writeAdminError(w, http.StatusConflict, "this node name is reserved")
		return
	}

	validated, err := config.ValidateNode(config.Node{
		Name: req.Name, Transport: req.Transport, UpstreamURL: req.UpstreamURL,
		Command: req.Command, Args: req.Args, PinRefreshIntervalSeconds: req.PinRefreshIntervalSeconds,
	})
	if err != nil {
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}

	sn := store.Node{Name: validated.Name, Transport: validated.Transport, Args: validated.Args, Source: store.NodeSourceAdmin}
	if validated.UpstreamURL != "" {
		sn.UpstreamURL = &validated.UpstreamURL
	}
	if validated.Command != "" {
		sn.Command = &validated.Command
	}
	if validated.PinRefreshIntervalSeconds > 0 {
		sn.PinRefreshIntervalSeconds = &validated.PinRefreshIntervalSeconds
	}

	created, err := a.store.CreateNode(r.Context(), sn)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeAdminError(w, http.StatusConflict, "a node with this name already exists")
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "failed to create node")
		return
	}
	if a.nodeRegistrar != nil {
		if err := a.nodeRegistrar.AddNode(validated); err != nil {
			slog.Error("adminapi: node created in the store but live registration failed; a restart is still needed for this node", "node", created.Name, "err", err)
		}
	}
	a.logAdminAction(r, "create_node", created.Name)
	writeJSON(w, http.StatusCreated, toNodeResponse(created))
}

// deleteNode refuses to delete a "config"-sourced node (story 5): doing
// so via this API would just have it reappear on the very next restart,
// since config.json is upserted back into the store on every startup.
// Like createNode, applies live to the running gateway (issue #57) via
// NodeRegistrar after the store delete succeeds -- an in-flight session
// already on this node keeps working (RemoveNode's own doc comment,
// story 5); only *new* sessions/mints are blocked immediately. Same
// best-effort, log-don't-fail posture as createNode's live-apply.
func (a *AdminAPI) deleteNode(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	existing, err := a.store.GetNodeByName(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		writeAdminError(w, http.StatusNotFound, "node not found")
		return
	}
	if err != nil {
		writeAdminError(w, http.StatusInternalServerError, "failed to look up node")
		return
	}
	if existing.Source == store.NodeSourceConfig {
		writeAdminError(w, http.StatusConflict, "this node is defined in config.json; remove it there instead")
		return
	}
	if err := a.store.DeleteNode(r.Context(), name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Deleted by a concurrent request in the window since the
			// existence check above -- same outcome a request that never
			// found it in the first place gets.
			writeAdminError(w, http.StatusNotFound, "node not found")
			return
		}
		writeAdminError(w, http.StatusInternalServerError, "failed to delete node")
		return
	}
	if a.nodeRegistrar != nil {
		if err := a.nodeRegistrar.RemoveNode(name); err != nil {
			slog.Error("adminapi: node deleted from the store but live removal failed; a restart is still needed to fully remove this node", "node", name, "err", err)
		}
	}
	a.logAdminAction(r, "delete_node", name)
	w.WriteHeader(http.StatusNoContent)
}
