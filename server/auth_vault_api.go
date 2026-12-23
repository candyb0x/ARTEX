package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The offline vault is ready only after this lifecycle has completed a
// successful sweep. Public status never contains user or task identifiers.
func (s *Server) vaultStatusPayload(p Principal, authenticated bool) vaultResponse {
	var v *vaultService
	if s.m != nil {
		v = s.m.vault
	}
	resp := vaultResponse{
		"enabled": v != nil && v.enabled, "protected": v.protectsInstance(),
		"state": "disabled", "starting": false, "ready": false, "degraded": false,
		"degraded_reasons": []string{},
	}
	if v == nil {
		return resp
	}
	if !v.enabled {
		resp["state"] = "locked"
		return resp
	}

	running := v.running.Load()
	cleanup := v.cleanup.snapshot()
	switch {
	case !running:
		resp["state"], resp["degraded"] = "stopped", true
		resp["degraded_reasons"] = []string{"background_stopped"}
	case cleanup.Degraded:
		resp["state"], resp["degraded"] = "degraded", true
		resp["degraded_reasons"] = []string{"cleanup_failed"}
	case !cleanup.RunActive || !cleanup.RunSettled || !cleanup.RunSuccess:
		resp["state"], resp["starting"] = "starting", true
	default:
		resp["state"], resp["ready"] = "ready", true
	}
	if !authenticated || p.UserID <= 0 || p.Method == AuthLegacyToken || !v.admins[p.UserID] {
		return resp
	}
	resp["background"] = "stopped"
	if running {
		resp["background"] = "running"
	}
	resp["cleanup_ready"] = cleanup.RunActive && cleanup.RunSettled && cleanup.RunSuccess
	if !cleanup.LastSuccess.IsZero() {
		resp["last_cleanup_success"] = cleanup.LastSuccess.UTC().Format(time.RFC3339Nano)
	}
	if !cleanup.LastAttempt.IsZero() {
		resp["last_cleanup_attempt"] = cleanup.LastAttempt.UTC().Format(time.RFC3339Nano)
	}
	resp["last_cleanup_error"] = cleanup.FailureReason
	resp["metrics"] = vaultResponse{
		"dropped": v.dropped.Load(), "queue_full": v.queueFull.Load(),
		"write_errors": v.writeErrors.Load(), "cleanup_failures": cleanup.Failures,
	}
	return resp
}

func (s *Server) registerVault(m *apiMux) {
	s.handle(m, "GET /api/auth-vault/status", perm.Authenticated, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p, ok := requestPrincipal(r)
		writeJSON(w, http.StatusOK, s.vaultStatusPayload(p, ok))
	})
	for pattern, action := range map[string]string{
		"GET /api/tasks/{id}/auth-observations":             "observations",
		"PUT /api/tasks/{id}/auth-observations":             "observe",
		"GET /api/tasks/{id}/auth-sessions":                 "sessions",
		"POST /api/tasks/{id}/auth-enrollments":             "enroll",
		"POST /api/tasks/{id}/auth-sessions":                "bind",
		"POST /api/tasks/{id}/auth-sessions/{bid}/verify":   "verify",
		"POST /api/tasks/{id}/auth-sessions/{bid}/simulate": "simulate",
		"DELETE /api/tasks/{id}/auth-sessions/{bid}":        "detach",
		"GET /api/tasks/{id}/auth-sessions/{bid}/events":    "task_events",
		"GET /api/auth-vault/entries":                       "entries",
		"GET /api/auth-vault/entries/{eid}":                 "entry",
		"GET /api/auth-vault/entries/{eid}/events":          "events",
		"POST /api/auth-vault/entries/{eid}/suspend":        "suspend",
		"POST /api/auth-vault/entries/{eid}/resume":         "resume",
		"DELETE /api/auth-vault/entries/{eid}":              "revoke",
	} {
		s.handle(m, pattern, perm.Authenticated, func(w http.ResponseWriter, r *http.Request) { s.vaultAPI(w, r, action) })
	}
}

type vaultError struct {
	code   int
	reason string
}

func (e vaultError) Error() string { return e.reason }

var (
	deniedVault   = vaultError{403, "ACCESS_DENIED"}
	missingVault  = vaultError{404, "NOT_FOUND"}
	invalidVault  = vaultError{422, "INVALID_REQUEST"}
	staleVault    = vaultError{412, "VERSION_CHANGED"}
	conflictVault = vaultError{409, "STATE_CONFLICT"}
)

func writeVaultError(w http.ResponseWriter, err error) {
	var failure vaultError
	var driver *pgconn.PgError
	switch {
	case errors.As(err, &failure):
	case errors.Is(err, db.ErrEnrollmentLogin):
		failure = deniedVault
	case errors.Is(err, sql.ErrNoRows):
		failure = missingVault
	case errors.As(err, &driver) && (driver.Code == "23505" || driver.Code == "40001" || driver.Code == "40P01"):
		failure = conflictVault
	default:
		failure = vaultError{503, "POLICY_UNAVAILABLE"}
	}
	writeErr(w, failure.code, failure.reason)
}

type vaultCall struct {
	service          *vaultService
	tx               *sql.Tx
	ctx              context.Context
	task             av.Task
	user             int64
	login            db.EnrollmentLogin
	manage           bool
	now              time.Time
	action, eid, bid string
	revision         int64
	body             []byte
	affected         []int64
}
type vaultResponse = map[string]any

func (s *Server) vaultAPI(w http.ResponseWriter, r *http.Request, action string) {
	w.Header().Set("Cache-Control", "no-store")
	if s.m == nil || s.m.vault == nil {
		writeVaultError(w, missingVault)
		return
	}
	v := s.m.vault
	p, ok := requestPrincipal(r)
	if !ok || p.UserID <= 0 || p.Method == AuthLegacyToken || !v.enabled {
		writeVaultError(w, deniedVault)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	tx, err := v.pg.BeginTx(ctx, nil)
	if err != nil {
		writeVaultError(w, err)
		return
	}
	defer tx.Rollback()
	c := vaultCall{ctx: ctx, tx: tx, user: p.UserID, service: v, action: action, eid: r.PathValue("eid"), bid: r.PathValue("bid")}
	if action == "enroll" {
		c.login = db.EnrollmentLogin{SessionID: p.SessionID, ExpiresAt: p.ExpiresAt}
	}
	data, err := c.execute(r)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeVaultError(w, err)
		return
	}
	if r.Method != http.MethodGet && c.task.ID != 0 {
		if task, ok := s.m.Task(strconv.FormatInt(c.task.ID, 10)); ok {
			task.Notify()
		}
	}
	for _, id := range c.affected {
		if t, ok := s.m.Task(strconv.FormatInt(id, 10)); ok {
			t.Notify()
		}
	}
	writeJSON(w, 200, data)
}

func loadVaultTask(ctx context.Context, tx *sql.Tx, id int64) (t av.Task, err error) {
	err = tx.QueryRowContext(ctx, `SELECT id,auth_epoch,auth_observe,deadline_at,
 status='running' AND NOT paused AND NOT queued,status IN ('failed','done','timeout')
 FROM tasks WHERE id=$1 AND archived_at IS NULL AND deleted_at IS NULL FOR SHARE`, id).
		Scan(&t.ID, &t.Epoch, &t.Observe, &t.Deadline, &t.Running, &t.Ended)
	return
}

// Never accept the caller's role, owner or task from tool arguments.
func (v *vaultService) access(ctx context.Context, tx *sql.Tx, user, task int64) (view, manage bool, err error) {
	var active bool
	var permission string
	err = tx.QueryRowContext(ctx, `SELECT u.disabled_at IS NULL,COALESCE((SELECT permission FROM auth_vault_acl
 WHERE user_id=u.id AND task_id=$2 AND expires_at>clock_timestamp() FOR SHARE),'') FROM users u WHERE u.id=$1 FOR SHARE`, user, task).Scan(&active, &permission)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil || !active {
		return false, false, err
	}
	manage = v.admins[user] || permission == "manage_auth" || task == 0 // global queries always restrict to the authenticated owner
	return manage || permission == "view_auth", manage, nil
}

func (c *vaultCall) execute(r *http.Request) (any, error) {
	var task int64
	raw := r.PathValue("id")
	if c.action == "entries" || c.action == "entry" {
		if ids, ok := r.URL.Query()["task_id"]; ok {
			if len(ids) != 1 || ids[0] == "" {
				return nil, invalidVault
			}
			raw = ids[0]
		}
	}
	if raw != "" {
		var err error
		if task, err = strconv.ParseInt(raw, 10, 64); err != nil || task <= 0 || raw != strconv.FormatInt(task, 10) {
			return nil, invalidVault
		}
		c.task, err = loadVaultTask(c.ctx, c.tx, task)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, deniedVault
		}
		if err != nil {
			return nil, err
		}
	}
	view, manage, err := c.service.access(c.ctx, c.tx, c.user, task)
	if err != nil {
		return nil, err
	}
	if !view || (!manage && c.action != "sessions" && c.action != "observations") {
		return nil, deniedVault
	}
	c.manage = manage
	for _, raw := range []string{c.eid, c.bid} {
		if raw != "" && !vaultUUID(raw) {
			return nil, missingVault
		}
	}
	if r.Method == http.MethodGet {
		c.now = time.Now().UTC()
		return c.read(r)
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return nil, deniedVault
	}
	key := r.Header.Get("Idempotency-Key")
	if !vaultUUID(key) {
		return nil, invalidVault
	}
	c.body, err = io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(c.body) > 4096 {
		return nil, invalidVault
	}
	if c.action != "enroll" && c.action != "observe" {
		c.revision, err = strconv.ParseInt(strings.Trim(r.Header.Get("If-Match"), "\""), 10, 64)
		if err != nil || c.revision < 1 {
			return nil, staleVault
		}
	}
	// The unique key serializes concurrent retries. Store only a fixed-shape
	// acknowledgement, never a body, a supplied URL or a copy of an entry.
	digest := sha256.Sum256([]byte(r.Method + " " + r.URL.Path + "\x00" + r.Header.Get("If-Match") + "\x00" + string(c.body)))
	result, err := c.tx.ExecContext(c.ctx, `INSERT INTO auth_request_log(user_id,request_id,digest) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, c.user, key, digest[:])
	if err != nil {
		return nil, err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		var prev, reply []byte
		err = c.tx.QueryRowContext(c.ctx, "SELECT digest,result FROM auth_request_log WHERE user_id=$1 AND request_id=$2", c.user, key).Scan(&prev, &reply)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(digest[:], prev) {
			return nil, conflictVault
		}
		return json.RawMessage(reply), nil
	}
	c.now = time.Now().UTC()
	reply, err := c.change()
	if err != nil {
		return nil, err
	}
	if err = c.audit("OK"); err != nil {
		return nil, err
	}
	// Collect the affected set while holding the version lock. The trigger
	// marks revoked bindings with this transaction's timestamp.
	switch c.action {
	case "suspend", "resume", "verify", "revoke", "simulate":
		rows, err := c.tx.QueryContext(c.ctx, `SELECT DISTINCT task_id FROM task_auth_sessions
			WHERE entry_id=$1 AND task_id<>$2 AND (revoked_at IS NULL OR revoked_at=now())`, c.eid, c.task.ID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			c.affected = append(c.affected, id)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	payload, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	_, err = c.tx.ExecContext(c.ctx, "UPDATE auth_request_log SET result=$1 WHERE user_id=$2 AND request_id=$3", string(payload), c.user, key)
	return reply, err
}
func vaultUUID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && s == u.String()
}
func (c *vaultCall) audit(reason string) error {
	_, err := c.tx.ExecContext(c.ctx, `INSERT INTO auth_session_events(entry_id,task_id,actor_id,action,reason)
 VALUES(NULLIF($1,'')::uuid,NULLIF($2::bigint,0),$3,$4,$5)`, c.eid, c.task.ID, c.user, c.action, reason)
	return err
}

func (v *vaultService) bindings(ctx context.Context, tx *sql.Tx, t av.Task, now time.Time) ([]av.Binding, error) {
	rows, err := db.VaultBindings(ctx, tx, t.ID, now)
	if err != nil {
		return nil, err
	}
	approved := make(map[int64]bool)
	for i := range rows {
		b := &rows[i]
		if _, ok := approved[b.Grantor]; !ok {
			_, manage, err := v.access(ctx, tx, b.Grantor, t.ID)
			if err != nil {
				return nil, err
			}
			approved[b.Grantor] = manage
		}
		b.Decide(t, now, approved[b.Grantor] && b.Owner == b.Grantor)
	}
	return rows, nil
}

// Null means that binding eligibility has not been evaluated for a task.
// This is distinct from a task-specific denial.
type vaultEntryView struct {
	av.Entry
	CanBind     *bool `json:"can_bind"`
	LinkedTasks int   `json:"linked_tasks"`
}

func (c *vaultCall) entryViews(entries []av.Entry) ([]vaultEntryView, error) {
	counts := make(map[string]int)
	linked := make(map[string]bool)
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.EndedAt == nil {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) > 0 {
		// Owner pages expose counts only. Never return another task's ID,
		// session key or run details to this task.
		rows, err := c.tx.QueryContext(c.ctx, `SELECT entry_id::text,count(*),bool_or(task_id=$1)
 FROM task_auth_sessions WHERE revoked_at IS NULL AND binding_until>$2
 AND entry_id=ANY($3::text[]::uuid[]) GROUP BY entry_id`, c.task.ID, c.now, ids)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var count int
			var bound bool
			if err := rows.Scan(&id, &count, &bound); err != nil {
				return nil, err
			}
			counts[id], linked[id] = count, bound
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	out := make([]vaultEntryView, 0, len(entries))
	for _, e := range entries {
		e.Project(c.task, c.now)
		var eligible *bool
		if c.task.ID > 0 {
			if linked[e.ID] && e.CanBind {
				e.CanBind = false
				e.Reason = "ALREADY_BOUND"
			}
			eligible = &e.CanBind
		}
		out = append(out, vaultEntryView{Entry: e, CanBind: eligible, LinkedTasks: counts[e.ID]})
	}
	return out, nil
}

func (c *vaultCall) read(r *http.Request) (any, error) {
	switch c.action {
	case "observations":
		if !c.service.protectsInstance() {
			return nil, vaultError{409, "CHANNEL_UNSUPPORTED"}
		}
		list, err := c.service.pg.AuthObservations(c.ctx, c.task.ID)
		return vaultResponse{"observations": list}, err
	case "sessions":
		list, err := c.service.bindings(c.ctx, c.tx, c.task, c.now)
		for i := range list {
			list[i].CanVerify = c.manage && list[i].Owner == c.user
		}
		isolated := c.service.protectsInstance()
		return vaultResponse{"enabled": true, "synthetic": true, "protected": isolated, "can_manage": c.manage, "observations_enabled": isolated && c.task.Observe, "sessions": list}, err
	case "entries":
		query := r.URL.Query()
		ended := false
		if len(query["after"]) > 1 || len(query["view"]) > 1 {
			return nil, invalidVault
		}
		if query.Has("view") {
			if query.Get("view") != "ended" || c.task.ID != 0 {
				return nil, invalidVault
			}
			ended = true
		}
		var cursor *string
		if s := query.Get("after"); s != "" {
			if !vaultUUID(s) {
				return nil, invalidVault
			}
			cursor = &s
		}
		list, err := db.VaultEntriesByState(c.ctx, c.tx, c.user, c.now, cursor, ended)
		if err != nil {
			return nil, err
		}
		data := vaultResponse{"synthetic": true}
		if len(list) > 100 {
			list = list[:100]
			data["next"] = list[99].ID
		}
		views, err := c.entryViews(list)
		data["entries"] = views
		return data, err
	case "entry":
		e, err := db.VaultEntry(c.ctx, c.tx, c.eid, c.user, false, c.now)
		if err != nil {
			return nil, err
		}
		views, err := c.entryViews([]av.Entry{e})
		if err != nil {
			return nil, err
		}
		return views[0], nil
	case "events":
		// History needs the owner check but never needs to open a marker.
		var ok bool
		if err := c.tx.QueryRowContext(c.ctx, "SELECT true FROM auth_vault_entries WHERE id=$1 AND owner_user_id=$2", c.eid, c.user).Scan(&ok); err != nil {
			return nil, err
		}
	case "task_events":
		err := c.tx.QueryRowContext(c.ctx, "SELECT entry_id::text FROM task_auth_sessions WHERE task_id=$1 AND id=$2", c.task.ID, c.bid).Scan(&c.eid)
		if err != nil {
			return nil, err
		}
	default:
		return nil, invalidVault
	}
	rows, err := c.tx.QueryContext(c.ctx, `SELECT action,reason,occurred_at FROM auth_session_events
 WHERE entry_id=$1 AND ($2::bigint=0 OR task_id=$2) AND occurred_at>now()-interval '30 days'
 ORDER BY id DESC LIMIT 100`, c.eid, c.task.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []vaultResponse{}
	for rows.Next() {
		var a, reason string
		var at time.Time
		if err := rows.Scan(&a, &reason, &at); err != nil {
			return nil, err
		}
		events = append(events, vaultResponse{"action": a, "reason": reason, "occurred_at": at})
	}
	return vaultResponse{"events": events}, rows.Err()
}
