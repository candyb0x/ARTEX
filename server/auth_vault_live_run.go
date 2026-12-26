package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/google/uuid"
)

// SupportsLive reports whether this run grants the live vault tools.
func (r *vaultRun) SupportsLive() bool { return r != nil && r.v != nil && r.v.enabled && r.v.live }

// SupportsStrictLive reports whether this run enforces zero-trace strict live
// restrictions (GET/HEAD only, no response bodies, no raw traffic capture).
func (r *vaultRun) SupportsStrictLive() bool {
	return r != nil && r.v != nil && r.v.enabled && r.v.live && r.v.strict
}

func (r *vaultRun) aliasOf(key string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.aliases[key]
}

func (r *vaultRun) addAlias(key, bindingID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.aliases[key]; ok && cur != bindingID {
		return false
	}
	r.aliases[key] = bindingID
	return true
}

func (r *vaultRun) workerContextOK(ctx context.Context, ri agent.RunInfo) bool {
	if r == nil || r.v == nil || !r.v.enabled || !r.v.live || r.claim == "" {
		return false
	}
	r.mu.RLock()
	ended := r.ended[ri.RunID]
	r.mu.RUnlock()
	if ended {
		return false
	}
	if ri.TaskID != r.task || agent.RunInfoFrom(ctx) != ri || ri.IntentID <= 0 ||
		uuid.Validate(ri.RunID) != nil || ri.SessionID != "" {
		return false
	}
	return true
}

// liveClaimOK confirms the worker still owns a running intent of this task
// with the claim token captured when the run started.
func (r *vaultRun) liveClaimOK(ctx context.Context, tx *sql.Tx, tID int64, ri agent.RunInfo) (bool, error) {
	if r == nil || r.claim == "" || ri.IntentID <= 0 {
		return false, nil
	}
	var active int64
	err := tx.QueryRowContext(ctx, `SELECT n.id FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
 WHERE t.id=$1 AND n.exploration_id=$2 AND n.id=$3 AND n.kind='intent' AND n.state='running' AND n.unclaim_token=$4 FOR SHARE OF n`,
		tID, ri.ExplorationID, ri.IntentID, r.claim).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func normalizeDiscoveryFilter(host, origin string) (hostNorm, originNorm string, err error) {
	if origin != "" {
		o, h, err := av.NormalizeOrigin(origin)
		if err != nil {
			return "", "", vaultError{422, "INVALID_REQUEST"}
		}
		originNorm, hostNorm = o, h
	}
	if host != "" {
		h, err := av.NormalizeHost(host)
		if err != nil {
			return "", "", vaultError{422, "INVALID_REQUEST"}
		}
		if hostNorm != "" && hostNorm != h {
			return "", "", vaultError{422, "INVALID_REQUEST"}
		}
		hostNorm = h
	}
	return hostNorm, originNorm, nil
}

// ListAuthSessionsFor returns the task's bound live sessions and the reusable
// verified vault entries eligible for this task, filtered by host/origin.
func (r *vaultRun) ListAuthSessionsFor(ctx context.Context, ri agent.RunInfo, host, origin string) (agent.LiveSessionList, error) {
	var out agent.LiveSessionList
	if r == nil || r.v == nil || !r.v.enabled || !r.v.live {
		return out, deniedVault
	}
	if ri.TaskID != r.task || agent.RunInfoFrom(ctx).TaskID != r.task || ri.SessionID != "" {
		return out, deniedVault
	}
	hostNorm, originNorm, err := normalizeDiscoveryFilter(host, origin)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := r.v.pg.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	t, err := loadVaultTask(ctx, tx, r.task)
	if err != nil {
		return out, err
	}
	if t.Epoch != r.epoch || !t.Running {
		return out, nil
	}
	now := time.Now().UTC()
	list, err := r.v.bindings(ctx, tx, t, now)
	if err != nil {
		return out, err
	}
	boundEntry := map[string]bool{}
	for _, b := range list {
		if !b.Live() || !r.v.isAdmin(b.Owner) {
			continue
		}
		// An operator approval or manual binding may land after this run
		// started. Register its alias unless the run already pinned that name
		// to another binding; the binding still counts as bound.
		if r.aliasOf(b.Key) == "" {
			r.addAlias(b.Key, b.BindingID)
		}
		boundEntry[b.ID] = true
		if r.aliasOf(b.Key) != b.BindingID {
			continue
		}
		if hostNorm != "" && b.Host != hostNorm {
			continue
		}
		if originNorm != "" && b.Origin != originNorm {
			continue
		}
		out.Bound = append(out.Bound, agent.LiveBoundSession{
			SessionKey: b.Key, Origin: b.Origin, Host: b.Host, AuthKind: b.AuthKind, ActorRef: b.Actor,
			State: b.State, Verified: b.State == "verified", Usable: b.Usable, Reason: b.Reason, UsableUntil: b.UseUntil,
		})
	}
	entries, err := db.LiveReusableEntries(ctx, tx, now, hostNorm, originNorm)
	if err != nil {
		return out, err
	}
	for _, e := range entries {
		if boundEntry[e.ID] {
			continue
		}
		allowed, err := r.v.allowedInTask(ctx, tx, t, e)
		if err != nil {
			return out, err
		}
		if !allowed {
			continue
		}
		view, manage, err := r.v.access(ctx, tx, e.Owner, t.ID)
		if err != nil {
			return out, err
		}
		if !view || !manage || !r.v.isAdmin(e.Owner) || e.ReuseReviewRequired {
			continue
		}
		e.Project(t, now)
		if e.State != "verified" || !e.CanBind {
			continue
		}
		var verifiedAt time.Time
		if e.VerifiedAt != nil {
			verifiedAt = *e.VerifiedAt
		}
		out.Available = append(out.Available, agent.VaultAvailableSession{
			EntryID: e.ID, Origin: e.Origin, Host: e.Host, AuthKind: e.AuthKind, ActorRef: e.Actor, VerifiedAt: verifiedAt,
		})
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

func acquireReasonForState(e av.Entry) string {
	switch e.State {
	case "verified":
		if !e.CanBind {
			if e.Reason == "" {
				return "BINDING_EXPIRED"
			}
			return e.Reason
		}
		return "OK"
	case "pending", "stale":
		return "VERIFICATION_REQUIRED"
	case "expired", "retention_ended":
		return "BINDING_EXPIRED"
	default:
		return "REVOKED"
	}
}

// AcquireAuthSession binds a verified reusable vault entry to the running
// task, or records a pending operator-approval request when the task has not
// enabled automatic binding.
func (r *vaultRun) AcquireAuthSession(ctx context.Context, ri agent.RunInfo, req agent.AcquireAuthSessionRequest) (agent.AcquireAuthSessionResult, error) {
	var out agent.AcquireAuthSessionResult
	if !r.workerContextOK(ctx, ri) {
		return out, deniedVault
	}
	if !vaultUUID(req.EntryID) {
		return agent.AcquireAuthSessionResult{Reason: "OPERATION_DENIED"}, nil
	}
	if req.SessionKey != "" && !av.ValidKey(req.SessionKey) {
		return agent.AcquireAuthSessionResult{Reason: "OPERATION_DENIED"}, nil
	}
	hostNorm, originNorm, err := normalizeDiscoveryFilter(req.Host, req.Origin)
	if err != nil || hostNorm == "" {
		return agent.AcquireAuthSessionResult{Reason: "OPERATION_DENIED"}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := r.v.pg.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	t, err := loadVaultTask(ctx, tx, ri.TaskID)
	if err != nil {
		return out, err
	}
	if !t.Running || t.Epoch != r.epoch {
		return agent.AcquireAuthSessionResult{Reason: "RUN_ENDED"}, nil
	}
	ok, err := r.liveClaimOK(ctx, tx, t.ID, ri)
	if err != nil {
		return out, err
	}
	if !ok {
		return agent.AcquireAuthSessionResult{Reason: "RUN_ENDED"}, nil
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('vault-acquire:'||($1::bigint)::text,0))", t.ID); err != nil {
		return out, err
	}
	var owner int64
	err = tx.QueryRowContext(ctx, `SELECT owner_user_id FROM auth_vault_entries WHERE id=$1 AND source_kind IN ('proxy','manual')`, req.EntryID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return agent.AcquireAuthSessionResult{Reason: "NOT_FOUND"}, nil
	}
	if err != nil {
		return out, err
	}
	e, err := db.VaultEntry(ctx, tx, req.EntryID, owner, true, now)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return agent.AcquireAuthSessionResult{Reason: "NOT_FOUND"}, nil
		}
		return out, err
	}
	if !e.Live() || e.Mode != "reusable" || e.ReuseReviewRequired || !r.v.isAdmin(e.Owner) {
		return agent.AcquireAuthSessionResult{Reason: "SCOPE_DENIED"}, nil
	}
	if e.Host != hostNorm || (originNorm != "" && e.Origin != originNorm) {
		return agent.AcquireAuthSessionResult{Reason: "SCOPE_DENIED"}, nil
	}
	inScope, err := r.v.allowedInTask(ctx, tx, t, e)
	if err != nil {
		return out, err
	}
	if !inScope {
		return agent.AcquireAuthSessionResult{Reason: "SCOPE_DENIED"}, nil
	}
	_, manage, err := r.v.access(ctx, tx, e.Owner, t.ID)
	if err != nil {
		return out, err
	}
	if !manage {
		return agent.AcquireAuthSessionResult{Reason: "OPERATION_DENIED"}, nil
	}
	// An existing live binding for this entry is returned with its real
	// eligibility (the binding may have expired, gone stale or been revoked).
	if bid, key, _, _, err := db.VaultActiveBindingForEntry(ctx, tx, t.ID, e.ID, now); err == nil {
		if r.aliasOf(key) == "" {
			r.addAlias(key, bid)
		}
		if r.aliasOf(key) != bid {
			return agent.AcquireAuthSessionResult{Reason: "VERSION_CHANGED"}, nil
		}
		b, err := db.LockVaultBinding(ctx, tx, t.ID, bid, "", now)
		if err != nil {
			return out, err
		}
		_, manage, err := r.v.access(ctx, tx, b.Grantor, t.ID)
		if err != nil {
			return out, err
		}
		b.Decide(t, now, manage && b.Grantor == b.Owner)
		status := "denied"
		reason := b.Reason
		if b.Usable {
			status, reason = "bound", "OK"
		} else if reason == "" || reason == "OK" {
			reason = "VERIFICATION_REQUIRED"
		}
		return agent.AcquireAuthSessionResult{
			Status: status, SessionKey: key, EntryID: e.ID, Origin: e.Origin, Host: e.Host,
			AuthKind: e.AuthKind, ActorRef: e.Actor, Reason: reason, Verified: b.State == "verified", Usable: b.Usable, UsableUntil: b.UseUntil,
		}, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	e.Project(t, now)
	if reason := acquireReasonForState(e); reason != "OK" {
		return agent.AcquireAuthSessionResult{Reason: reason, EntryID: e.ID}, nil
	}
	policy, err := db.VaultTaskPolicy(ctx, tx, t.ID)
	if err != nil {
		return out, err
	}
	key := req.SessionKey
	if key == "" {
		// Deterministic valid key derived from the entry id, disambiguated on
		// collision with active bindings or aliases; a random suffix is the
		// final fallback so eight collisions cannot make acquisition fail.
		base := "vault_" + strings.ReplaceAll(e.ID[:8], "-", "")
		key = base
		available := false
		for i := 0; i < 8; i++ {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_auth_sessions WHERE task_id=$1 AND session_key=$2 AND revoked_at IS NULL)`, t.ID, key).Scan(&exists); err != nil {
				return out, err
			}
			if !exists && r.aliasOf(key) == "" {
				available = true
				break
			}
			key = base + "_" + string(rune('a'+i))
		}
		if !available {
			key = base + "_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		}
	} else {
		if r.aliasOf(key) != "" {
			return agent.AcquireAuthSessionResult{Reason: "ALIAS_CONFLICT"}, nil
		}
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_auth_sessions WHERE task_id=$1 AND session_key=$2 AND revoked_at IS NULL)`, t.ID, key).Scan(&exists); err != nil {
			return out, err
		}
		if exists {
			return agent.AcquireAuthSessionResult{Reason: "ALIAS_CONFLICT"}, nil
		}
	}
	if !r.v.effectiveAutoBind(policy) {
		if existing, err := db.FindPendingVaultAcquisition(ctx, tx, t.ID, e.ID); err == nil {
			return agent.AcquireAuthSessionResult{
				Status: "pending_approval", RequestID: existing.ID, SessionKey: existing.SessionKey,
				EntryID: e.ID, Origin: e.Origin, Host: e.Host, AuthKind: e.AuthKind, ActorRef: e.Actor,
				Reason: "APPROVAL_REQUIRED",
			}, nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return out, err
		}
		acq, err := db.CreateVaultAcquisition(ctx, tx, t.ID, e.ID, e.Version, key, e.Host, e.Origin, ri.RunID)
		if err != nil {
			return out, err
		}
		if err := db.VaultRecordEvent(ctx, tx, e.ID, t.ID, e.Owner, "acquire_request", "APPROVAL_REQUIRED"); err != nil {
			return out, err
		}
		if err := tx.Commit(); err != nil {
			return out, err
		}
		return agent.AcquireAuthSessionResult{
			Status: "pending_approval", RequestID: acq.ID, SessionKey: acq.SessionKey,
			EntryID: e.ID, Origin: e.Origin, Host: e.Host, AuthKind: e.AuthKind, ActorRef: e.Actor,
			Reason: "APPROVAL_REQUIRED",
		}, nil
	}
	// Auto-bind: operator enabled auto_bind_vault_scope for this task and all
	// acquisition preconditions hold.
	until := e.RetainUntil
	if e.Expires.Before(until) {
		until = e.Expires
	}
	if e.LoginUntil != nil && e.LoginUntil.Before(until) {
		until = *e.LoginUntil
	}
	if t.Deadline != nil && t.Deadline.Before(until) {
		until = *t.Deadline
	}
	if !until.After(now.Add(av.Margin)) {
		return agent.AcquireAuthSessionResult{Reason: "BINDING_EXPIRED"}, nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE task_auth_sessions SET revoked_at=now() WHERE task_id=$1 AND revoked_at IS NULL AND binding_until<=now()", t.ID); err != nil {
		return out, err
	}
	bindingID := uuid.NewString()
	res, err := tx.ExecContext(ctx, `INSERT INTO task_auth_sessions(id,task_id,entry_id,material_version,session_key,granted_by,binding_until)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE $7::timestamptz>clock_timestamp()`, bindingID, t.ID, e.ID, e.Version, key, e.Owner, until)
	if err != nil {
		return out, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return agent.AcquireAuthSessionResult{Reason: "BINDING_EXPIRED"}, nil
	}
	if err := db.VaultRecordEvent(ctx, tx, e.ID, t.ID, e.Owner, "acquire", "OK"); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	if !r.addAlias(key, bindingID) {
		return agent.AcquireAuthSessionResult{Reason: "ALIAS_CONFLICT"}, nil
	}
	useUntil := av.Earliest(until, e.Expires.Add(-av.Margin), e.RetainUntil)
	if e.Due != nil {
		useUntil = av.Earliest(useUntil, *e.Due)
	}
	if t.Deadline != nil {
		useUntil = av.Earliest(useUntil, *t.Deadline)
	}
	return agent.AcquireAuthSessionResult{
		Status: "bound", SessionKey: key, EntryID: e.ID, Origin: e.Origin, Host: e.Host,
		AuthKind: e.AuthKind, ActorRef: e.Actor, Reason: "OK", Verified: true, Usable: true, UsableUntil: useUntil,
	}, nil
}

// live_strict allows only read-only GET/HEAD; ordinary live mode allows
// standard HTTP methods with server-injected credentials and scrubbed bodies.
func validManagedMethod(method string, strict bool) bool {
	switch method {
	case http.MethodGet, http.MethodHead:
		return true
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return !strict
	default:
		return false
	}
}

func redactSecrets(text string, secrets []string) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	for _, s := range secrets {
		if len(s) >= 3 && strings.Contains(text, s) {
			text = strings.ReplaceAll(text, s, "[REDACTED]")
		}
	}
	return text
}

func safeManagedResponseHeaders(respHeader http.Header, payload av.CredentialPayload, secrets []string) map[string]string {
	if len(respHeader) == 0 {
		return nil
	}
	payloadHdrs := make(map[string]bool, len(payload.Headers))
	for k := range payload.Headers {
		payloadHdrs[strings.ToLower(strings.TrimSpace(k))] = true
	}
	names := make([]string, 0, len(respHeader))
	for k := range respHeader {
		names = append(names, k)
	}
	sort.Strings(names)
	out := map[string]string{}
	for _, name := range names {
		lower := strings.ToLower(strings.TrimSpace(name))
		switch lower {
		case "", "set-cookie", "cookie", "authorization", "proxy-authorization", "proxy-authenticate", "www-authenticate":
			continue
		}
		if payloadHdrs[lower] {
			continue
		}
		vals := respHeader.Values(name)
		if len(vals) == 0 {
			continue
		}
		joined := redactSecrets(strings.Join(vals, ", "), secrets)
		if len(joined) > 2048 {
			joined = joined[:2048]
		}
		out[http.CanonicalHeaderKey(name)] = joined
		if len(out) >= 32 {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func secretValuesForRedaction(p av.CredentialPayload, respHeader http.Header) []string {
	seen := map[string]bool{}
	var out []string
	addRaw := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < 3 || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < 3 {
			return
		}
		addRaw(v)
		if len(v) >= 6 {
			addRaw(url.QueryEscape(v))
			addRaw(base64.StdEncoding.EncodeToString([]byte(v)))
			addRaw(base64.RawURLEncoding.EncodeToString([]byte(v)))
		}
	}
	for _, c := range p.Cookies {
		add(c.Value)
	}
	if p.Authorization != "" {
		add(p.Authorization)
		if _, token, ok := av.AuthorizationCredential(p.Authorization); ok {
			add(token)
		} else if token, ok := av.BearerToken(p.Authorization); ok {
			add(token)
		}
	}
	for _, v := range p.Headers {
		add(v)
	}
	// Newly issued credential headers in the response are not returned either.
	for _, raw := range headerValuesFold(respHeader, "Set-Cookie") {
		resp := &http.Response{Header: http.Header{"Set-Cookie": []string{raw}}}
		for _, c := range resp.Cookies() {
			if c != nil && c.Value != "" {
				add(c.Value)
			}
		}
	}
	for _, v := range headerValuesFold(respHeader, "Authorization") {
		add(v)
		if _, token, ok := av.AuthorizationCredential(v); ok {
			add(token)
		} else if token, ok := av.BearerToken(v); ok {
			add(token)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

type managedPlan struct {
	opID          string
	commitOutcome db.VaultCommitOutcome
	task          av.Task
	leaseID       string
	taskID        int64
	taskEpoch     int64
	entry         av.Entry
	binding       av.Binding
	payload       av.CredentialPayload
	target        *url.URL
	headers       http.Header
	addrs         []netip.Addr
	until         time.Time
	runID         string
	intentID      int64
	method        string
	body          string
	sessionKey    string
}

// prepareManagedHTTP performs every authorization and scope check in one short
// transaction, issues the run lease, and snapshots the decrypted credential.
// It commits before any network call, so no row lock is held across the send.
func (r *vaultRun) prepareManagedHTTP(ctx context.Context, ri agent.RunInfo, req agent.ManagedHTTPRequest) (*managedPlan, agent.ManagedHTTPResult, error) {
	var out agent.ManagedHTTPResult
	out.SessionKey = req.SessionKey
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	out.Method = method
	if !validManagedMethod(method, r.v.strict) {
		out.Reason = "OPERATION_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if !av.ValidKey(req.SessionKey) || len(req.URL) == 0 || len(req.URL) > 2048 {
		out.Reason = "OPERATION_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if r.v.strict && req.Body != "" {
		out.Reason = "OPERATION_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if len(req.Body) > av.MaxManagedRequestBody || ((method == http.MethodGet || method == http.MethodHead) && req.Body != "") {
		out.Reason = "OPERATION_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if len(req.Headers) > 32 {
		out.Reason = "OPERATION_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	target, origin, host, err := av.TargetOrigin(req.URL)
	if err != nil || (target.Scheme != "https" && (r.v.strict || target.Scheme != "http")) {
		out.Reason = "SCOPE_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	callerHeaders := http.Header{}
	for name, value := range req.Headers {
		n := strings.TrimSpace(name)
		if n == "" || len(n) > 128 || len(value) > 4096 || strings.ContainsAny(n, ":\r\n") || strings.ContainsAny(value, "\r\n") {
			out.Reason = "OPERATION_DENIED"
			out.Sent = boolPtr(false)
			return nil, out, nil
		}
		canonical := http.CanonicalHeaderKey(n)
		if av.HeaderDenied(n, nil) || strings.EqualFold(n, "Proxy-Authorization") || strings.EqualFold(n, "Cookie") || strings.EqualFold(n, "Authorization") {
			out.Reason = "OPERATION_DENIED"
			out.Sent = boolPtr(false)
			return nil, out, nil
		}
		callerHeaders[canonical] = []string{value}
	}
	if !r.workerContextOK(ctx, ri) {
		out.Reason = "RUN_ENDED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	tx, err := r.v.pg.BeginTx(ctx, nil)
	if err != nil {
		return nil, out, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	t, err := loadVaultTask(ctx, tx, ri.TaskID)
	if err != nil {
		return nil, out, err
	}
	if !t.Running || t.Epoch != r.epoch {
		out.Reason = "RUN_ENDED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	ok, err := r.liveClaimOK(ctx, tx, t.ID, ri)
	if err != nil {
		return nil, out, err
	}
	if !ok {
		out.Reason = "RUN_ENDED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	alias := r.aliasOf(req.SessionKey)
	if alias == "" {
		out.Reason = "BINDING_REQUIRED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	b, err := db.LockVaultBinding(ctx, tx, t.ID, "", req.SessionKey, now)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			out.Reason = "BINDING_REQUIRED"
			out.Sent = boolPtr(false)
			return nil, out, nil
		}
		return nil, out, err
	}
	if alias != b.BindingID {
		out.Reason = "VERSION_CHANGED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if !b.Live() || !r.v.isAdmin(b.Owner) {
		out.Reason = "OPERATION_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	_, manage, err := r.v.access(ctx, tx, b.Grantor, t.ID)
	if err != nil {
		return nil, out, err
	}
	b.Decide(t, now, manage && b.Grantor == b.Owner)
	if !b.Usable {
		out.Reason = b.Reason
		if out.Reason == "" || (out.Reason == "OK" && !b.Usable) {
			out.Reason = "VERIFICATION_REQUIRED"
		}
		out.Sent = boolPtr(false)
		out.Verification = "unusable"
		if err := db.VaultRecordEvent(ctx, tx, b.ID, t.ID, 0, "use", out.Reason); err != nil {
			return nil, out, err
		}
		if err := tx.Commit(); err != nil {
			return nil, out, err
		}
		return nil, out, nil
	}
	if b.Origin != origin || b.Host != host {
		out.Reason = "SCOPE_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	inScope, err := r.v.allowedInTask(ctx, tx, t, b.Entry)
	if err != nil {
		return nil, out, err
	}
	if !inScope {
		out.Reason = "SCOPE_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	payload, err := db.OpenVaultCredential(ctx, tx, b.Entry, now)
	if err != nil {
		out.Reason = "MATERIAL_UNAVAILABLE"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if payload.Origin != b.Origin || payload.AuthKind != b.AuthKind {
		out.Reason = "MATERIAL_UNAVAILABLE"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	for name := range callerHeaders {
		for pname := range payload.Headers {
			if strings.EqualFold(name, pname) {
				out.Reason = "OPERATION_DENIED"
				out.Sent = boolPtr(false)
				return nil, out, nil
			}
		}
	}
	authHeaders, err := injectCredential(payload, target)
	if err != nil {
		out.Reason = "SCOPE_DENIED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	// Caller headers (already validated against reserved names and payload
	// credential headers) are passed through; server-injected credentials
	// always win and cannot be overridden.
	mergedHeaders := callerHeaders.Clone()
	for name, values := range authHeaders {
		mergedHeaders[name] = values
	}
	until := av.Earliest(b.UseUntil, now.Add(av.Freshness))
	if deadline, ok := ctx.Deadline(); ok {
		until = av.Earliest(until, deadline)
	}
	if !until.After(now) {
		out.Reason = "BINDING_EXPIRED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE auth_run_leases SET revoked_at=now()
 WHERE run_id=$1 AND binding_id=$2 AND revoked_at IS NULL AND lease_until<=clock_timestamp()`, ri.RunID, b.BindingID); err != nil {
		return nil, out, err
	}
	var leaseID string
	err = tx.QueryRowContext(ctx, `INSERT INTO auth_run_leases(id,task_id,binding_id,run_id,intent_id,task_epoch,version_epoch,lease_until)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE $8::timestamptz>clock_timestamp()
 ON CONFLICT(run_id,binding_id) WHERE revoked_at IS NULL DO UPDATE
 SET lease_until=LEAST(auth_run_leases.lease_until,EXCLUDED.lease_until)
 WHERE auth_run_leases.intent_id=EXCLUDED.intent_id AND auth_run_leases.task_epoch=EXCLUDED.task_epoch
 AND auth_run_leases.version_epoch=EXCLUDED.version_epoch AND auth_run_leases.lease_until>clock_timestamp()
 RETURNING id::text`, uuid.NewString(), t.ID, b.BindingID, ri.RunID, ri.IntentID, t.Epoch, b.Epoch, until).Scan(&leaseID)
	if errors.Is(err, sql.ErrNoRows) {
		out.Reason = "RUN_ENDED"
		out.Sent = boolPtr(false)
		return nil, out, nil
	}
	if err != nil {
		return nil, out, err
	}
	if err := tx.Commit(); err != nil {
		return nil, out, err
	}
	return &managedPlan{
		opID: uuid.NewString(),
		task: t, leaseID: leaseID, taskID: t.ID, taskEpoch: t.Epoch, entry: b.Entry, binding: b, payload: payload,
		target: target, headers: mergedHeaders, until: until, runID: ri.RunID,
		intentID: ri.IntentID, method: method, body: req.Body, sessionKey: req.SessionKey,
	}, out, nil
}

// Finalize failure injection points are package test seams. Production code
// leaves them nil/zero and uses PostgreSQL directly.
var (
	vaultAfterManagedCommit func()
	vaultFinalizeWriteHook  func() error
	vaultFinalizeBegin      = func(ctx context.Context, pg *db.DB) (*sql.Tx, error) { return pg.BeginTx(ctx, nil) }
	vaultFinalizeCommit     = func(tx *sql.Tx) error { return tx.Commit() }
	vaultFinalizeReconcile  = db.VaultReconcileOperation
)

func sanitizeManagedFailure(result agent.ManagedHTTPResult, reason string) agent.ManagedHTTPResult {
	if reason == "" {
		reason = "OUTCOME_UNKNOWN"
	}
	// Preserve only the factual "was a request sent" bit and an existing
	// non-success classification (for example "stale" on 401). Never carry a
	// body, header, status, evidence reference or usable/verified marker into a
	// rejected or unconfirmed branch.
	verification := "unusable"
	targetStatus := 0
	if result.Verification != "" && result.Verification != "verified" {
		verification = result.Verification
		targetStatus = result.TargetStatus
	}
	return agent.ManagedHTTPResult{Sent: result.Sent, Reason: reason, Verification: verification, TargetStatus: targetStatus}
}

func (r *vaultRun) reconcileManagedCommit(plan *managedPlan) (db.VaultCommitOutcome, error) {
	if r == nil || r.v == nil || r.v.pg == nil || plan == nil || strings.TrimSpace(plan.opID) == "" {
		return db.VaultCommitUnknown, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return vaultFinalizeReconcile(ctx, r.v.pg, plan.opID)
}

func (r *vaultRun) finishManagedHTTP(plan *managedPlan, result agent.ManagedHTTPResult, outcome av.Outcome, decision av.Decision, now time.Time) (agent.ManagedHTTPResult, error) {
	if plan != nil && strings.TrimSpace(plan.opID) == "" {
		plan.opID = uuid.NewString()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tx, err := vaultFinalizeBegin(ctx, r.v.pg)
	if err != nil {
		if plan != nil {
			plan.commitOutcome = db.VaultCommitNotFound
		}
		return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), err
	}
	defer tx.Rollback()
	reason := result.Reason
	if reason == "" {
		reason = "OUTCOME_UNKNOWN"
	}
	current, err := r.leaseCurrent(ctx, tx, plan)
	if err != nil {
		return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), err
	}
	if !current {
		reason = "VERSION_CHANGED"
		result = sanitizeManagedFailure(result, reason)
	} else if decision.State != plan.binding.State {
		if _, err := applyOfflineOutcome(ctx, tx, plan.taskID, plan.binding, now, outcome); err != nil {
			if errors.Is(err, staleVault) {
				reason = "VERSION_CHANGED"
				result = sanitizeManagedFailure(result, reason)
			} else {
				return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), err
			}
		}
	}
	if hook := vaultFinalizeWriteHook; hook != nil {
		if err := hook(); err != nil {
			if plan != nil {
				plan.commitOutcome = db.VaultCommitNotFound
			}
			return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), err
		}
	}
	if err := db.VaultRecordEventWithOperation(ctx, tx, plan.binding.ID, plan.taskID, 0, "use", reason, plan.opID); err != nil {
		return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), err
	}
	if err := vaultFinalizeCommit(tx); err != nil {
		// A failed Commit may still have persisted the transaction. Reconcile
		// strictly by unique operation_id (never fuzzy entry/task/time match)
		// for audit/recovery classification, and NEVER republish business success.
		reconciled, _ := r.reconcileManagedCommit(plan)
		plan.commitOutcome = reconciled
		return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), err
	}
	plan.commitOutcome = db.VaultCommitConfirmed
	if hook := vaultAfterManagedCommit; hook != nil {
		hook()
	}
	// There is intentionally no second store write here. The only durable
	// artifact is the minimal audit row committed above. Before publishing a
	// success receipt, re-check the lease in a fresh read-only transaction so a
	// revocation committed between finalize and publication cannot publish a
	// usable result.
	if reason == "OK" && current {
		verifyTx, beginErr := r.v.pg.BeginTx(ctx, nil)
		if beginErr != nil {
			return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), beginErr
		}
		stillCurrent, checkErr := r.leaseCurrent(ctx, verifyTx, plan)
		_ = verifyTx.Rollback()
		if checkErr != nil {
			return sanitizeManagedFailure(result, "OUTCOME_UNKNOWN"), checkErr
		}
		if !stillCurrent {
			reason = "VERSION_CHANGED"
			current = false
			result = sanitizeManagedFailure(result, reason)
		}
	}
	if !current || reason != "OK" || !result.Usable || !result.Verified {
		if reason == "OK" {
			reason = "OUTCOME_UNKNOWN"
		}
		return sanitizeManagedFailure(result, reason), nil
	}
	// In live_strict mode, withhold upstream bodies, content types, and
	// headers completely. Ordinary live mode returns already-scrubbed content
	// while still withholding cross-store traffic references.
	result.TrafficID = ""
	if r.v.strict {
		result.Body, result.ContentType, result.Headers, result.Truncated = "", "", nil, false
	}
	result.Reason = reason
	return result, nil
}

// ManagedHTTP sends one server-controlled authenticated request using the
// bound live session. The credential is injected only in-process; the target
// must match the entry origin, an operator-approved task scope and the task's
// intercept block rules. No database lock is held during the network call.
func (r *vaultRun) ManagedHTTP(ctx context.Context, ri agent.RunInfo, req agent.ManagedHTTPRequest) (agent.ManagedHTTPResult, error) {
	plan, out, err := r.prepareManagedHTTP(ctx, ri, req)
	if err != nil {
		return out, err
	}
	if plan == nil {
		return out, nil
	}
	// Resolve and validate every address after the locked phase. No database
	// transaction is open during DNS or the request itself.
	if r.v.upstreamError() != nil {
		out.Reason = "POLICY_UNAVAILABLE"
		out.Sent = boolPtr(false)
		return r.finishManagedHTTP(plan, out, av.Outcome{}, av.Decision{State: plan.binding.State, Reason: "NO_CHANGE"}, time.Now().UTC())
	}
	policy := vaultDialPolicy{taskID: plan.taskID, owner: plan.entry.Owner, origin: plan.entry.Origin, host: plan.entry.Host}
	addrs, err := r.v.resolveTargetScoped(ctx, policy, plan.target.Hostname())
	if err != nil {
		out.Reason = "SCOPE_DENIED"
		out.Sent = boolPtr(false)
		return r.finishManagedHTTP(plan, out, av.Outcome{}, av.Decision{State: plan.binding.State, Reason: "NO_CHANGE"}, time.Now().UTC())
	}
	blocked, err := r.v.blockedByRules(ctx, plan.taskID, plan.target.Hostname(), addrs, plan.target.String())
	if err != nil {
		return out, err
	}
	if blocked {
		out.Reason = "SCOPE_DENIED"
		out.Sent = boolPtr(false)
		return r.finishManagedHTTP(plan, out, av.Outcome{}, av.Decision{State: plan.binding.State, Reason: "NO_CHANGE"}, time.Now().UTC())
	}
	plan.addrs = addrs
	now := time.Now().UTC()
	var reqBody io.Reader
	if plan.body != "" {
		reqBody = strings.NewReader(plan.body)
	}
	httpReq, err := http.NewRequestWithContext(withVaultDial(ctx, plan.taskID, plan.addrs), plan.method, plan.target.String(), reqBody)
	if err != nil {
		out.Reason = "OPERATION_DENIED"
		out.Sent = boolPtr(false)
		return out, nil
	}
	for name, values := range plan.headers {
		httpReq.Header[name] = values
	}
	if !r.checkLease(ctx, plan) {
		out.Sent = boolPtr(false)
		out.Reason = "VERSION_CHANGED"
		return r.finishManagedHTTP(plan, out, av.Outcome{}, av.Decision{State: plan.binding.State}, time.Now().UTC())
	}
	netCtx, cancel := context.WithDeadline(httpReq.Context(), av.Earliest(plan.until, time.Now().Add(10*time.Second)))
	defer cancel()
	httpReq = httpReq.WithContext(netCtx)
	resp, err := r.v.httpClient().Do(httpReq)
	if err != nil {
		reason := "OUTCOME_UNKNOWN"
		out.Reason = reason
		out.Sent = nil
		out.Verified = false
		out.Usable = false
		done, ferr := r.finishManagedHTTP(plan, out, av.Outcome{}, av.Decision{State: plan.binding.State, Reason: "NO_CHANGE"}, now)
		if ferr != nil {
			return out, ferr
		}
		return done, nil
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	out.TargetStatus = status
	out.Sent = boolPtr(true)
	out.Verification = "verified"
	out.Verified = true
	out.Usable = true
	out.Reason = "OK"
	if !r.v.strict {
		// Read a bounded response body and scrub any echoed or newly-issued
		// credential values before returning business content to the agent.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, av.MaxManagedBody+1))
		if len(raw) > av.MaxManagedBody {
			out.Truncated = true
			raw = raw[:av.MaxManagedBody]
		}
		secrets := secretValuesForRedaction(plan.payload, resp.Header)
		out.Body = redactSecrets(string(raw), secrets)
		out.ContentType = redactSecrets(strings.TrimSpace(resp.Header.Get("Content-Type")), secrets)
		out.Headers = safeManagedResponseHeaders(resp.Header, plan.payload, secrets)
	}
	// Final release is gated by finishManagedHTTP's post-commit lease check.
	now = time.Now().UTC()
	outcome := av.Outcome{
		Status:         status,
		SessionCleared: responseSetCookieDeletes(resp.Header, plan.payload, now),
		LoginRedirect:  loginRedirect(status, resp.Header),
	}
	decision := plan.binding.Reassess(now, outcome)
	if decision.State != plan.binding.State {
		out.Verified = false
		out.Usable = false
		out.Reason = decision.Reason
		if decision.State == "stale" {
			out.Verification = "stale"
		} else {
			out.Verification = "failed"
		}
	}
	return r.finishManagedHTTP(plan, out, outcome, decision, now)
}

func boolPtr(v bool) *bool { return &v }
