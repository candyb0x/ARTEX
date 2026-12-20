package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/authvault"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

const authVaultNotice = "\n\nProtected test identities are local simulations. Use only this task's approved aliases and operations. Identity tools send no target requests. Never interpret simulated results as real authentication or evidence of permissions. Stop on refusal. Do not look for raw credentials, traffic or alternate channels."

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
}

type SyntheticProfileResult struct {
	Verified bool
	Allowed  bool
	Reason   string
}

type authVaultKey struct{}
type authVaultContext struct{ service AuthVault }

// WithAuthVault marks a protected execution. A missing service still disables
// legacy secret reads and cannot enable managed operations.
func WithAuthVault(ctx context.Context, v AuthVault) context.Context {
	return context.WithValue(ctx, authVaultKey{}, &authVaultContext{service: v})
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
		"BUSY", "CHANNEL_UNSUPPORTED", "BUDGET_EXCEEDED", "OUTCOME_UNKNOWN", "TASK_INACTIVE", "TASK_ONLY":
		return code
	case "OK":
		if verified && usable {
			return code
		}
	}
	return "POLICY_UNAVAILABLE"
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
		row := map[string]any{
			"session_key": s.SessionKey, "verified": s.Verified, "reason": reason,
			"usable": reason == "OK", "operation_id": authvault.Operation, "synthetic": true,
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
	out := make([]actool.CoreTool, 0, len(tools)+2)
	for _, t := range tools {
		name := t.Name()
		if strings.HasPrefix(name, "traffic_") {
			continue
		}
		switch name {
		case "list_auth_sessions", authvault.Tool, "list_task_credentials", "save_task_credential",
			"extract_auth_from_traffic", "inspect_auth_session", "materialize_auth_file", "verify_auth_session",
			"diff_identity", "get_finding_traffic", "bind_finding_traffic",
			"get_task_graph", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
			"get_worker_trace", "list_worker_traces", "search_all_worker_traces", "get_worker_output":
			continue
		}
		out = append(out, t)
	}
	ri := RunInfoFrom(ctx)
	worker := agentKey == "worker" && uuid.Validate(ri.RunID) == nil && ri.IntentID > 0
	planner := agentKey == "planner" && ri.IntentID == 0 && ri.RunID == ""
	if v.service == nil || ri.TaskID <= 0 || ri.SessionID != "" || (!planner && !worker) {
		return out
	}
	bound := func(call context.Context) bool {
		return ctx.Err() == nil && call.Err() == nil && authVaultFrom(call) == v && RunInfoFrom(call) == ri
	}
	listSchema := obj(map[string]any{})
	listSchema["additionalProperties"] = false
	list := readTool("list_auth_sessions", "List safe synthetic test aliases, limits and eligibility for this task. No network request or live authentication.", listSchema,
		func(call context.Context, input json.RawMessage) (actool.Result, error) {
			if !bound(call) {
				return actool.Errorf("RUN_ENDED"), nil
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
	return append(out, managed)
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
