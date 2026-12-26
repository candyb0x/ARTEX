package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/authvault"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

const authVaultNotice = "\n\nProtected test identities are local simulations. Use only this task's approved aliases and operations. Identity tools send no target requests. Never interpret simulated results as real authentication or evidence of permissions. Stop on refusal. Do not look for raw credentials, traffic or alternate channels."

// liveAuthVaultNotice applies to Workers when the vault holds protected live credentials.
const liveAuthVaultNotice = "\n\nA protected authentication session vault is available for this task. Use list_auth_sessions (optionally with host or origin) to inspect bound sessions and verified reusable entries, acquire_auth_session to request a session for an in-scope host, and managed_http_request to send controlled authenticated HTTP requests with server-injected credentials. Credentials are never shown to you: never ask for, print or search for raw cookies or tokens. Stop on refusal or when a session becomes unusable."

// liveStrictAuthVaultNotice applies in live_strict zero-trace mode.
const liveStrictAuthVaultNotice = "\n\nA strict protected authentication session vault is available for this task. Use list_auth_sessions (optionally with host or origin) to see bound sessions and verified reusable entries, acquire_auth_session to request a session for a host in the approved task scope, and managed_http_request (GET/HEAD only, status-only receipts) to make a controlled authenticated request. Credentials are injected by the server and never shown to you: never ask for, print or search for raw cookies or tokens. Respect refusals and scope limits; stop when a session is unusable."

// livePlannerAuthVaultNotice applies to the Planner, which has list_auth_sessions
// for visibility but does not hold acquire_auth_session or managed_http_request.
const livePlannerAuthVaultNotice = "\n\nA protected authentication session vault is available for this task. Use list_auth_sessions (optionally with host or origin) to inspect bound sessions and verified reusable entries before dispatching authenticated testing intents. Instruct Workers to discover, acquire and use vault sessions with list_auth_sessions, acquire_auth_session and managed_http_request rather than searching for raw cookies or tokens."

type authVaultStrictLive interface {
	SupportsStrictLive() bool
}

func isStrictLiveService(svc AuthVault) bool {
	if s, ok := svc.(authVaultStrictLive); ok {
		return s.SupportsStrictLive()
	}
	return false
}

func authVaultNoticeFor(ctx context.Context) string {
	if v := authVaultFrom(ctx); v != nil {
		if live, ok := v.service.(AuthVaultLive); ok && live.SupportsLive() {
			if isStrictLiveService(v.service) {
				return liveStrictAuthVaultNotice
			}
			return liveAuthVaultNotice
		}
	}
	return authVaultNotice
}

func plannerAuthVaultNoticeFor(ctx context.Context) string {
	if v := authVaultFrom(ctx); v != nil {
		if live, ok := v.service.(AuthVaultLive); ok && live.SupportsLive() {
			return livePlannerAuthVaultNotice
		}
	}
	return authVaultNotice
}

// AuthVault only models an offline test identity. Neither request nor response
// types carry secrets, URLs, HTTP messages or an externally usable grant.
type AuthVault interface {
	ListAuthSessions(context.Context, int64) ([]AuthSessionSummary, error)
	ReadSyntheticProfile(context.Context, RunInfo, string) (SyntheticProfileResult, error)
	EndAuthRun(context.Context, RunInfo) error
}

type AuthSessionSummary struct {
	SessionKey  string
	Verified    bool
	Usable      bool
	Reason      string
	UsableUntil time.Time
	Origin      string
	Host        string
	AuthKind    string
	ActorRef    string
	State       string
	Live        bool
}

type SyntheticProfileResult struct {
	Verified bool
	Allowed  bool
	Reason   string
}

// LiveSessionList is the metadata-only discovery projection of the live vault.
type LiveSessionList struct {
	Bound     []LiveBoundSession
	Available []VaultAvailableSession
}

type LiveBoundSession struct {
	SessionKey  string
	Origin      string
	Host        string
	AuthKind    string
	ActorRef    string
	State       string
	Verified    bool
	Usable      bool
	Reason      string
	UsableUntil time.Time
}

type VaultAvailableSession struct {
	EntryID    string
	Origin     string
	Host       string
	AuthKind   string
	ActorRef   string
	VerifiedAt time.Time
}

type AcquireAuthSessionRequest struct {
	EntryID    string
	Host       string
	Origin     string
	SessionKey string
}

type AcquireAuthSessionResult struct {
	Status      string // bound | pending_approval | denied
	SessionKey  string
	RequestID   string
	EntryID     string
	Origin      string
	Host        string
	AuthKind    string
	ActorRef    string
	Reason      string
	Verified    bool
	Usable      bool
	UsableUntil time.Time
}

type ManagedHTTPRequest struct {
	SessionKey string
	Method     string
	URL        string
	Headers    map[string]string
	Body       string
}

type ManagedHTTPResult struct {
	SessionKey   string
	Method       string
	Sent         *bool
	Verified     bool
	Usable       bool
	Reason       string
	TargetStatus int
	Body         string
	Truncated    bool
	ContentType  string
	Headers      map[string]string
	TrafficID    string
	Verification string
}

// AuthVaultLive is implemented by the server's live runtime. Providers that
// only implement the offline AuthVault keep the original two-tool surface.
type AuthVaultLive interface {
	AuthVault
	SupportsLive() bool
	ListAuthSessionsFor(ctx context.Context, ri RunInfo, host, origin string) (LiveSessionList, error)
	AcquireAuthSession(ctx context.Context, ri RunInfo, req AcquireAuthSessionRequest) (AcquireAuthSessionResult, error)
	ManagedHTTP(ctx context.Context, ri RunInfo, req ManagedHTTPRequest) (ManagedHTTPResult, error)
}

type authVaultKey struct{}
type authVaultContext struct {
	service  AuthVault
	isolated bool
}

// WithAuthVault marks a protected execution: legacy secret reads and raw
// traffic tools are disabled. A missing service still disables them and cannot
// enable managed operations.
func WithAuthVault(ctx context.Context, v AuthVault) context.Context {
	return context.WithValue(ctx, authVaultKey{}, &authVaultContext{service: v, isolated: true})
}

// WithLiveAuthVault marks the coexisting live vault. It keeps the normal
// traffic and static-account tools available while still replacing any
// injected identity tools with the server-owned live ones.
func WithLiveAuthVault(ctx context.Context, v AuthVault) context.Context {
	return context.WithValue(ctx, authVaultKey{}, &authVaultContext{service: v, isolated: isStrictLiveService(v)})
}

// authVaultIsolated reports whether legacy tools and transcripts must be
// hidden for this run.
func authVaultIsolated(ctx context.Context) bool {
	v := authVaultFrom(ctx)
	return v != nil && v.isolated
}

func authVaultFrom(ctx context.Context) *authVaultContext {
	v, _ := ctx.Value(authVaultKey{}).(*authVaultContext)
	return v
}

// workerRunContext creates a new lifetime even for retries of the same intent.
// Captured tool closures must cease to work before any external cleanup begins.
func workerRunContext(ctx context.Context, ri RunInfo) (context.Context, func()) {
	v := authVaultFrom(ctx)
	if v == nil {
		return WithRunInfo(ctx, ri), func() {}
	}
	ri.RunID = uuid.NewString()
	ctx, cancel := context.WithCancel(WithRunInfo(ctx, ri))
	return ctx, func() {
		cancel()
		if v.service == nil {
			return
		}
		end, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		// Service errors and panics can contain data that must stay out of host logs.
		var failed bool
		defer func() {
			if recover() != nil || failed {
				slog.Warn("protected run cleanup pending", "task", ri.TaskID, "intent", ri.IntentID)
			}
		}()
		failed = v.service.EndAuthRun(end, ri) != nil
	}
}

func authReason(code string, verified, usable bool) string {
	switch code {
	case "BINDING_REQUIRED", "VERIFICATION_REQUIRED", "MATERIAL_UNAVAILABLE", "SCOPE_DENIED",
		"RUN_ENDED", "BINDING_EXPIRED", "REVOKED", "VERSION_CHANGED", "OPERATION_DENIED",
		"BUSY", "CHANNEL_UNSUPPORTED", "BUDGET_EXCEEDED", "OUTCOME_UNKNOWN", "TASK_INACTIVE", "TASK_ONLY",
		"APPROVAL_REQUIRED", "ALIAS_CONFLICT", "NOT_FOUND", "INVALID_REQUEST", "AUTHENTICATION_REQUIRED",
		"LOGIN_REDIRECT", "SIGNED_OUT", "SESSION_CLEARED", "IDENTITY_MISMATCH", "LIFETIME_ENDED",
		"EVIDENCE_STALE", "INCONCLUSIVE", "ASSERTION_MISSING", "NETWORK_ERROR", "REQUEST_TIMEOUT",
		"NOT_YET_VALID", "MATERIAL_EXPIRED":
		return code
	case "OK":
		if verified && usable {
			return code
		}
	}
	return "POLICY_UNAVAILABLE"
}

func safeVaultText(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := []rune(b.String())
	if len(out) > maxRunes {
		out = out[:maxRunes]
	}
	return string(out)
}

func safeAuthKind(s string) string {
	switch s {
	case authvault.AuthCookie, authvault.AuthBearer, authvault.AuthJWT, authvault.AuthHeader, authvault.AuthComposite:
		return s
	}
	return ""
}

func safeVerification(s string) string {
	switch s {
	case "verified", "stale", "failed", "inconclusive":
		return s
	}
	return ""
}

func errorReason(err error) string {
	if err == nil {
		return "POLICY_UNAVAILABLE"
	}
	code := err.Error()
	if len(code) == 0 || len(code) > 48 {
		return "POLICY_UNAVAILABLE"
	}
	for _, r := range code {
		if !(r >= 'A' && r <= 'Z' || r == '_') {
			return "POLICY_UNAVAILABLE"
		}
	}
	return authReason(code, false, false)
}

// authSessionRows is shared by the overview and the metadata-only tool. Do not
// marshal provider objects directly, including their free-form error strings.
func authSessionRows(ctx context.Context, v AuthVault, taskID int64) (rows []map[string]any, ok bool) {
	defer func() {
		if recover() != nil {
			rows, ok = nil, false
		}
	}()
	sessions, err := v.ListAuthSessions(ctx, taskID)
	if err != nil || ctx.Err() != nil {
		return nil, false
	}
	rows = make([]map[string]any, 0, len(sessions))
	for _, s := range sessions {
		if !authvault.ValidKey(s.SessionKey) {
			continue
		}
		reason := authReason(s.Reason, s.Verified, s.Usable)
		if reason == "OK" && !s.UsableUntil.After(time.Now()) {
			reason = "BINDING_EXPIRED"
		}
		synthetic := !s.Live
		op := authvault.Operation
		if s.Live {
			op = authvault.LiveOperation
		}
		row := map[string]any{
			"session_key": s.SessionKey, "verified": s.Verified, "reason": reason,
			"usable": reason == "OK", "operation_id": op, "synthetic": synthetic,
		}
		if s.Live {
			row["origin"] = safeVaultText(s.Origin, 256)
			row["host"] = safeVaultText(s.Host, 253)
			row["auth_kind"] = safeAuthKind(s.AuthKind)
			row["actor_ref"] = safeVaultText(s.ActorRef, 128)
			row["state"] = safeVaultText(s.State, 32)
		}
		if !s.UsableUntil.IsZero() {
			row["usable_until"] = s.UsableUntil.UTC().Format(time.RFC3339)
		}
		rows = append(rows, row)
	}
	return rows, true
}

func (t *ToolSet) addAuthSessionOverview(ctx context.Context, out map[string]any) {
	v, ri := authVaultFrom(ctx), RunInfoFrom(ctx)
	if v == nil || v.service == nil || ri.TaskID <= 0 || t.taskID != ri.TaskID || ri.SessionID != "" ||
		(t.worker != "planner" && ri.RunID == "") {
		return
	}
	if rows, ok := authSessionRows(ctx, v.service, ri.TaskID); ok && len(rows) > 0 {
		out["task_auth_sessions"] = rows
	}
}

// These are runtime capabilities. No seed, configurable argument defaults or
// ordinary chat bindings can provide one outside a protected task context.
func authVaultTools(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	v := authVaultFrom(ctx)
	if v == nil {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools)+4)
	for _, t := range tools {
		name := t.Name()
		if v.isolated {
			if strings.HasPrefix(name, "traffic_") {
				continue
			}
			switch name {
			case "list_auth_sessions", authvault.Tool, authvault.AcquireTool, authvault.LiveTool,
				"list_task_credentials", "save_task_credential",
				"extract_auth_from_traffic", "inspect_auth_session", "materialize_auth_file", "verify_auth_session",
				"diff_identity", "get_finding_traffic", "bind_finding_traffic",
				"get_task_graph", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
				"get_worker_trace", "list_worker_traces", "search_all_worker_traces", "get_worker_output":
				continue
			}
		} else {
			if isStrictLiveService(v.service) && strings.HasPrefix(name, "traffic_") {
				continue
			}
			// Live coexists with ordinary tools, but never trusts an injected
			// identity tool: always install the server-owned versions.
			switch name {
			case "list_auth_sessions", authvault.Tool, authvault.AcquireTool, authvault.LiveTool,
				"extract_auth_from_traffic", "inspect_auth_session", "materialize_auth_file", "verify_auth_session":
				continue
			}
		}
		out = append(out, t)
	}
	ri := RunInfoFrom(ctx)
	worker := agentKey == "worker" && uuid.Validate(ri.RunID) == nil && ri.IntentID > 0
	planner := agentKey == "planner" && ri.IntentID == 0 && ri.RunID == ""
	if v.service == nil || ri.TaskID <= 0 || ri.SessionID != "" || (!planner && !worker) {
		return out
	}
	liveSvc, _ := v.service.(AuthVaultLive)
	if liveSvc != nil && !liveSvc.SupportsLive() {
		liveSvc = nil
	}
	bound := func(call context.Context) bool {
		return ctx.Err() == nil && call.Err() == nil && authVaultFrom(call) == v && RunInfoFrom(call) == ri
	}
	listSchema := obj(map[string]any{})
	if liveSvc != nil {
		listSchema = obj(map[string]any{
			"host":   map[string]any{"type": "string", "maxLength": 253},
			"origin": map[string]any{"type": "string", "maxLength": 512},
		})
	}
	listSchema["additionalProperties"] = false
	listDesc := "List safe synthetic test aliases, limits and eligibility for this task. No network request or live authentication."
	if liveSvc != nil {
		listDesc = "List bound authentication sessions for this task and verified reusable vault entries matching an optional host or origin. Returns metadata only; no credential values. No network request is made."
	}
	list := readTool("list_auth_sessions", listDesc, listSchema,
		func(call context.Context, input json.RawMessage) (actool.Result, error) {
			if !bound(call) {
				return actool.Errorf("RUN_ENDED"), nil
			}
			if liveSvc != nil {
				host, origin, ok := parseLiveListInput(input)
				if !ok {
					return actool.Errorf("list_auth_sessions accepts optional host and origin strings"), nil
				}
				list, err := liveListDecision(call, liveSvc, ri, host, origin)
				if err != nil {
					return actool.Errorf(errorReason(err)), nil
				}
				if !bound(call) {
					return actool.Errorf("RUN_ENDED"), nil
				}
				boundRows := make([]map[string]any, 0, len(list.Bound))
				for _, s := range list.Bound {
					if !authvault.ValidKey(s.SessionKey) {
						continue
					}
					reason := authReason(s.Reason, s.State == "verified", s.Usable)
					if reason == "OK" && !s.UsableUntil.After(time.Now()) {
						reason = "BINDING_EXPIRED"
					}
					row := map[string]any{
						"session_key": s.SessionKey, "origin": safeVaultText(s.Origin, 256),
						"actor_ref": safeVaultText(s.ActorRef, 128), "auth_kind": safeAuthKind(s.AuthKind),
						"state": safeVaultText(s.State, 32), "usable": reason == "OK", "reason": reason,
					}
					if !s.UsableUntil.IsZero() {
						row["usable_until"] = s.UsableUntil.UTC().Format(time.RFC3339)
					}
					boundRows = append(boundRows, row)
				}
				availRows := make([]map[string]any, 0, len(list.Available))
				for _, e := range list.Available {
					if !validAgentUUID(e.EntryID) {
						continue
					}
					row := map[string]any{
						"entry_id": e.EntryID, "origin": safeVaultText(e.Origin, 256),
						"actor_ref": safeVaultText(e.ActorRef, 128), "auth_kind": safeAuthKind(e.AuthKind),
						"verified_at": e.VerifiedAt.UTC().Format(time.RFC3339),
					}
					availRows = append(availRows, row)
				}
				return jsonResult(map[string]any{"bound": boundRows, "available_in_vault": availRows, "synthetic": false, "live": true})
			}
			var empty map[string]json.RawMessage
			if len(input) > 512 || json.Unmarshal(input, &empty) != nil || empty == nil || len(empty) != 0 {
				return actool.Errorf("list_auth_sessions accepts an empty object"), nil
			}
			rows, ok := authSessionRows(call, v.service, ri.TaskID)
			if !ok || !bound(call) {
				return actool.Errorf("POLICY_UNAVAILABLE"), nil
			}
			return jsonResult(map[string]any{"sessions": rows, "synthetic": true})
		})
	out = append(out, list)
	if !worker {
		return out
	}
	if liveSvc == nil {
		schema := obj(map[string]any{
			"session_key":  map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
			"operation_id": map[string]any{"type": "string", "enum": []string{authvault.Operation}},
		}, "session_key", "operation_id")
		schema["additionalProperties"] = false
		// Serial tool calls because this read consumes a local usage grant.
		managed := writeTool(authvault.Tool, "Simulate read_profile for one approved task alias. The result is an offline fixture. No secrets or network access.", schema,
			func(call context.Context, input json.RawMessage) (actool.Result, error) {
				key := syntheticProfileKey(input)
				if key == "" {
					return actool.Errorf("OPERATION_DENIED"), nil
				}
				if !bound(call) {
					return profileReceipt(key, false, "RUN_ENDED")
				}
				verified, reason := syntheticProfileDecision(call, v.service, ri, key)
				if !bound(call) {
					return profileReceipt(key, false, "RUN_ENDED")
				}
				return profileReceipt(key, verified, reason)
			})
		out = append(out, managed)
		return out
	}
	acquireSchema := obj(map[string]any{
		"entry_id":    map[string]any{"type": "string", "minLength": 36, "maxLength": 36},
		"host":        map[string]any{"type": "string", "minLength": 1, "maxLength": 253},
		"origin":      map[string]any{"type": "string", "maxLength": 512},
		"session_key": map[string]any{"type": "string", "maxLength": 64},
	}, "entry_id", "host")
	acquireSchema["additionalProperties"] = false
	acquire := writeTool(authvault.AcquireTool, "Request a verified reusable vault authentication session for one host/origin in this task's approved scope. Returns a task session_key when bound, or a pending approval request. Never returns credential values.", acquireSchema,
		func(call context.Context, input json.RawMessage) (actool.Result, error) {
			req, ok := parseAcquireInput(input)
			if !ok {
				return actool.Errorf("OPERATION_DENIED"), nil
			}
			if !bound(call) {
				return actool.Errorf("RUN_ENDED"), nil
			}
			res, err := liveAcquireDecision(call, liveSvc, ri, req)
			if err != nil {
				return actool.Errorf(errorReason(err)), nil
			}
			if !bound(call) {
				return actool.Errorf("RUN_ENDED"), nil
			}
			return acquireReceipt(req, res)
		})
	out = append(out, acquire)
	strictLive := isStrictLiveService(v.service)
	var httpSchema map[string]any
	var httpDesc string
	if strictLive {
		httpSchema = obj(map[string]any{
			"session_key": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
			"method":      map[string]any{"type": "string", "enum": []string{"GET", "HEAD"}},
			"url":         map[string]any{"type": "string", "minLength": 1, "maxLength": 2048},
			"headers":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "maxLength": 4096}},
		}, "session_key", "method", "url")
		httpDesc = "Send one controlled read-only HTTP request with a bound task session_key. The server injects the real credential only for the approved origin and task scope; authentication headers cannot be overridden. Only GET and HEAD are permitted. Request bodies, response bodies and response headers are withheld."
	} else {
		httpSchema = obj(map[string]any{
			"session_key": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
			"method":      map[string]any{"type": "string", "enum": []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}},
			"url":         map[string]any{"type": "string", "minLength": 1, "maxLength": 2048},
			"headers":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string", "maxLength": 4096}},
			"body":        map[string]any{"type": "string", "maxLength": authvault.MaxManagedRequestBody},
		}, "session_key", "method", "url")
		httpDesc = "Send one controlled authenticated HTTP request with a bound task session_key. The server injects the real credential only for the approved origin and task scope; authentication headers cannot be overridden. Response bodies and safe headers are returned with credential values redacted."
	}
	httpSchema["additionalProperties"] = false
	managedHTTP := writeTool(authvault.LiveTool, httpDesc, httpSchema,
		func(call context.Context, input json.RawMessage) (actool.Result, error) {
			req, ok := parseManagedInput(input, strictLive)
			if !ok {
				return actool.Errorf("OPERATION_DENIED"), nil
			}
			if req.SessionKey == "" || !authvault.ValidKey(req.SessionKey) {
				return actool.Errorf("OPERATION_DENIED"), nil
			}
			if !bound(call) {
				return managedHTTPReceipt(req, ManagedHTTPResult{Reason: "RUN_ENDED", Sent: boolPointer(false)}, strictLive)
			}
			res, err := liveManagedDecision(call, liveSvc, ri, req)
			if err != nil {
				return actool.Errorf(errorReason(err)), nil
			}
			if !bound(call) {
				return managedHTTPReceipt(req, ManagedHTTPResult{Reason: "RUN_ENDED", Sent: boolPointer(false)}, strictLive)
			}
			return managedHTTPReceipt(req, res, strictLive)
		})
	out = append(out, managedHTTP)
	return out
}

func boolPointer(v bool) *bool { return &v }

func validAgentUUID(s string) bool {
	u, err := uuid.Parse(s)
	return err == nil && u != uuid.Nil && s == u.String()
}

func strictJSONObject(raw []byte, maxBytes int, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	if len(raw) == 0 || len(raw) > maxBytes {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, false
		}
		key, ok := k.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		var val json.RawMessage
		if err := d.Decode(&val); err != nil || len(val) == 0 || string(val) == "null" {
			return nil, false
		}
		out[key] = val
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

func strictJSONString(raw json.RawMessage, max int) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) != nil || len(s) > max {
		return "", false
	}
	return s, true
}

func parseLiveListInput(raw []byte) (host, origin string, ok bool) {
	fields, ok := strictJSONObject(raw, 1024, map[string]bool{"host": true, "origin": true})
	if !ok {
		return "", "", false
	}
	if v, exists := fields["host"]; exists {
		host, ok = strictJSONString(v, 253)
		if !ok {
			return "", "", false
		}
	}
	if v, exists := fields["origin"]; exists {
		origin, ok = strictJSONString(v, 512)
		if !ok {
			return "", "", false
		}
	}
	return host, origin, true
}

func parseAcquireInput(raw []byte) (req AcquireAuthSessionRequest, ok bool) {
	fields, ok := strictJSONObject(raw, 2048, map[string]bool{"entry_id": true, "host": true, "origin": true, "session_key": true})
	if !ok {
		return req, false
	}
	entry, hasEntry := fields["entry_id"]
	hostRaw, hasHost := fields["host"]
	if !hasEntry || !hasHost {
		return req, false
	}
	req.EntryID, ok = strictJSONString(entry, 36)
	if !ok || !validAgentUUID(req.EntryID) {
		return req, false
	}
	req.Host, ok = strictJSONString(hostRaw, 253)
	if !ok || strings.TrimSpace(req.Host) == "" {
		return req, false
	}
	if v, exists := fields["origin"]; exists {
		req.Origin, ok = strictJSONString(v, 512)
		if !ok {
			return req, false
		}
	}
	if v, exists := fields["session_key"]; exists {
		req.SessionKey, ok = strictJSONString(v, 64)
		if !ok || !authvault.ValidKey(req.SessionKey) {
			return req, false
		}
	}
	return req, true
}

func parseStrictHeaderMap(raw json.RawMessage, maxKeys, maxBytes int) (map[string]string, bool) {
	if len(raw) > maxBytes {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := map[string]string{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, false
		}
		name, ok := k.(string)
		if !ok || name == "" || len(name) > 128 {
			return nil, false
		}
		if _, dup := out[name]; dup {
			return nil, false
		}
		var val string
		if err := d.Decode(&val); err != nil || len(val) > 4096 {
			return nil, false
		}
		if len(out) >= maxKeys {
			return nil, false
		}
		out[name] = val
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

func parseManagedInput(raw []byte, strict bool) (req ManagedHTTPRequest, ok bool) {
	allowed := map[string]bool{"session_key": true, "method": true, "url": true, "headers": true}
	if !strict {
		allowed["body"] = true
	}
	fields, ok := strictJSONObject(raw, 200<<10, allowed)
	if !ok {
		return req, false
	}
	keyRaw, hasKey := fields["session_key"]
	methodRaw, hasMethod := fields["method"]
	urlRaw, hasURL := fields["url"]
	if !hasKey || !hasMethod || !hasURL {
		return req, false
	}
	req.SessionKey, ok = strictJSONString(keyRaw, 64)
	if !ok || !authvault.ValidKey(req.SessionKey) {
		return req, false
	}
	req.Method, ok = strictJSONString(methodRaw, 16)
	if !ok {
		return req, false
	}
	req.Method = strings.ToUpper(strings.TrimSpace(req.Method))
	switch req.Method {
	case "GET", "HEAD":
	case "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		if strict {
			return req, false
		}
	default:
		return req, false
	}
	req.URL, ok = strictJSONString(urlRaw, 2048)
	if !ok || strings.TrimSpace(req.URL) == "" {
		return req, false
	}
	if v, exists := fields["headers"]; exists {
		req.Headers, ok = parseStrictHeaderMap(v, 32, 16<<10)
		if !ok {
			return req, false
		}
	}
	if v, exists := fields["body"]; exists {
		if strict || req.Method == "GET" || req.Method == "HEAD" {
			return req, false
		}
		req.Body, ok = strictJSONString(v, authvault.MaxManagedRequestBody)
		if !ok {
			return req, false
		}
	}
	return req, true
}

func liveListDecision(ctx context.Context, live AuthVaultLive, ri RunInfo, host, origin string) (out LiveSessionList, err error) {
	defer func() {
		if recover() != nil {
			out, err = LiveSessionList{}, errors.New("POLICY_UNAVAILABLE")
		}
	}()
	return live.ListAuthSessionsFor(ctx, ri, host, origin)
}

func liveAcquireDecision(ctx context.Context, live AuthVaultLive, ri RunInfo, req AcquireAuthSessionRequest) (out AcquireAuthSessionResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = AcquireAuthSessionResult{}, errors.New("POLICY_UNAVAILABLE")
		}
	}()
	return live.AcquireAuthSession(ctx, ri, req)
}

func liveManagedDecision(ctx context.Context, live AuthVaultLive, ri RunInfo, req ManagedHTTPRequest) (out ManagedHTTPResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = ManagedHTTPResult{}, errors.New("POLICY_UNAVAILABLE")
		}
	}()
	return live.ManagedHTTP(ctx, ri, req)
}

func acquireReceipt(req AcquireAuthSessionRequest, res AcquireAuthSessionResult) (actool.Result, error) {
	receipt := map[string]any{
		"entry_id": safeVaultText(res.EntryID, 36), "session_key": "", "status": "denied",
		"reason": "POLICY_UNAVAILABLE", "usable": false, "verified": false, "synthetic": false,
	}
	switch res.Status {
	case "bound":
		if !authvault.ValidKey(res.SessionKey) {
			return actool.Errorf("POLICY_UNAVAILABLE"), nil
		}
		receipt["status"] = "bound"
		receipt["session_key"] = res.SessionKey
		receipt["reason"] = authReason("OK", true, true)
		receipt["usable"] = true
		receipt["verified"] = true
		receipt["origin"] = safeVaultText(res.Origin, 256)
		receipt["host"] = safeVaultText(res.Host, 253)
		receipt["auth_kind"] = safeAuthKind(res.AuthKind)
		receipt["actor_ref"] = safeVaultText(res.ActorRef, 128)
		if !res.UsableUntil.IsZero() {
			receipt["usable_until"] = res.UsableUntil.UTC().Format(time.RFC3339)
		}
		result, err := jsonResult(receipt)
		return result, err
	case "pending_approval":
		if !validAgentUUID(res.RequestID) || !authvault.ValidKey(res.SessionKey) {
			return actool.Errorf("POLICY_UNAVAILABLE"), nil
		}
		receipt["status"] = "pending_approval"
		receipt["request_id"] = res.RequestID
		receipt["session_key"] = res.SessionKey
		receipt["reason"] = authReason("APPROVAL_REQUIRED", false, false)
		receipt["origin"] = safeVaultText(res.Origin, 256)
		receipt["host"] = safeVaultText(res.Host, 253)
		receipt["auth_kind"] = safeAuthKind(res.AuthKind)
		receipt["actor_ref"] = safeVaultText(res.ActorRef, 128)
		result, err := jsonResult(receipt)
		return result, err
	default:
		reason := errorReason(errors.New(res.Reason))
		if reason == "POLICY_UNAVAILABLE" && res.Reason != "" && res.Reason != "POLICY_UNAVAILABLE" {
			reason = "POLICY_UNAVAILABLE"
		}
		receipt["reason"] = reason
		result, err := jsonResult(receipt)
		result.IsError = true
		return result, err
	}
}

func managedHTTPReceipt(req ManagedHTTPRequest, res ManagedHTTPResult, strict bool) (actool.Result, error) {
	reason := authReason(res.Reason, res.Verified, res.Usable)
	if res.Reason != "OK" {
		// Non-OK reasons are reported as-is when recognized, independent of
		// usable/verified flags.
		if r := errorReason(errors.New(res.Reason)); r != "POLICY_UNAVAILABLE" {
			reason = r
		}
	}
	if reason == "POLICY_UNAVAILABLE" && res.Reason == "RUN_ENDED" {
		reason = "RUN_ENDED"
	}
	receipt := map[string]any{
		"session_key": req.SessionKey, "operation_id": authvault.LiveOperation, "method": strings.ToUpper(strings.TrimSpace(req.Method)),
		"synthetic": false, "verified": res.Verified, "usable": reason == "OK" && res.Usable,
		"reason": reason, "sent": nil, "target_status": nil,
	}
	if res.Sent != nil {
		receipt["sent"] = *res.Sent
	}
	if res.TargetStatus > 0 {
		receipt["target_status"] = res.TargetStatus
	}
	// In live_strict mode, only structured status metadata reaches the model.
	// In ordinary live mode, return the server-redacted response body and safe
	// non-auth response headers on verified OK receipts.
	if !strict && reason == "OK" && res.Usable && res.Verified {
		receipt["body"] = res.Body
		receipt["truncated"] = res.Truncated
		if ct := safeVaultText(res.ContentType, 128); ct != "" {
			receipt["content_type"] = ct
		}
		if len(res.Headers) > 0 {
			safeHdrs := make(map[string]string, len(res.Headers))
			for k, v := range res.Headers {
				lower := strings.ToLower(strings.TrimSpace(k))
				switch lower {
				case "", "set-cookie", "cookie", "authorization", "proxy-authorization", "proxy-authenticate", "www-authenticate":
					continue
				}
				safeHdrs[safeVaultText(k, 128)] = safeVaultText(v, 2048)
			}
			if len(safeHdrs) > 0 {
				receipt["headers"] = safeHdrs
			}
		}
	}
	if v := safeVerification(res.Verification); v != "" {
		receipt["verification"] = v
	}
	result, err := jsonResult(receipt)
	result.IsError = reason != "OK"
	return result, err
}

// Reject duplicate fields, unknown keys, case aliases, nesting and trailing
// input even if the external tool schema validator is absent.
func syntheticProfileKey(raw []byte) string {
	if len(raw) > 512 {
		return ""
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return ""
	}
	values := make(map[string]string, 2)
	for d.More() {
		k, err := d.Token()
		if err != nil || (k != "session_key" && k != "operation_id") {
			return ""
		}
		name := k.(string)
		var s string
		if _, dup := values[name]; dup || d.Decode(&s) != nil {
			return ""
		}
		values[name] = s
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return ""
	}
	if _, err := d.Token(); err != io.EOF || values["operation_id"] != authvault.Operation || !authvault.ValidKey(values["session_key"]) {
		return ""
	}
	return values["session_key"]
}

func syntheticProfileDecision(ctx context.Context, service AuthVault, ri RunInfo, key string) (verified bool, reason string) {
	defer func() {
		if recover() != nil {
			verified, reason = false, "POLICY_UNAVAILABLE"
		}
	}()
	result, err := service.ReadSyntheticProfile(ctx, ri, key)
	if err != nil {
		return false, "POLICY_UNAVAILABLE"
	}
	return result.Verified, authReason(result.Reason, result.Verified, result.Allowed)
}

func profileReceipt(key string, verified bool, reason string) (actool.Result, error) {
	receipt := map[string]any{
		"session_key": key, "operation_id": authvault.Operation, "verified": verified,
		"synthetic": true, "sent": false, "target_status": nil, "reason": reason, "usable": reason == "OK",
	}
	if reason == "OK" {
		receipt["profile"] = map[string]any{"test_account": true, "actor_ref": authvault.Actor}
	}
	result, err := jsonResult(receipt)
	result.IsError = reason != "OK"
	return result, err
}
