package server

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"time"

	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/google/uuid"
)

// Each action has its own request type. Reject unknown fields, trailing data
// and null rather than quietly treating a malformed request as approval.
func (c *vaultCall) decode(dst any) error {
	data := bytes.TrimSpace(c.body)
	if len(data) == 0 || data[0] != '{' {
		return invalidVault
	}
	// encoding/json otherwise permits both duplicate and case-folded keys.
	shape := reflect.TypeOf(dst).Elem()
	left := make(map[string]bool, shape.NumField())
	for i := 0; i < shape.NumField(); i++ {
		left[shape.Field(i).Tag.Get("json")] = true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil {
		return invalidVault
	}
	for dec.More() {
		name, err := dec.Token()
		key, ok := name.(string)
		if err != nil || !ok || !left[key] {
			return invalidVault
		}
		delete(left, key)
		var raw json.RawMessage
		if dec.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) {
			return invalidVault
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') || len(left) != 0 || dec.Decode(new(any)) != io.EOF || json.Unmarshal(data, dst) != nil {
		return invalidVault
	}
	return nil
}
func (c *vaultCall) change() (vaultResponse, error) {
	if handled, reply, err := c.changeLive(); handled {
		return reply, err
	}
	if handled, reply, err := c.changeLiveCore(); handled {
		return reply, err
	}
	ok := vaultResponse{"ok": true, "synthetic": !c.service.live}
	switch c.action {
	case "observe":
		if !c.service.protectsInstance() {
			return nil, vaultError{409, "CHANNEL_UNSUPPORTED"}
		}
		var p struct {
			Enabled *bool `json:"enabled"`
		}
		if c.decode(&p) != nil || p.Enabled == nil || c.task.Ended {
			return nil, invalidVault
		}
		// Keep the original start on repeated enable. A disable must close
		// the consent window and remove its observations atomically.
		_, err := c.tx.ExecContext(c.ctx, `UPDATE tasks SET auth_observe=$2,auth_observe_since=CASE
 WHEN $2 AND auth_observe AND auth_observe_since IS NOT NULL THEN auth_observe_since
 WHEN $2 THEN clock_timestamp() END WHERE id=$1`, c.task.ID, *p.Enabled)
		if err == nil && !*p.Enabled {
			_, err = c.tx.ExecContext(c.ctx, "DELETE FROM auth_observations WHERE task_id=$1", c.task.ID)
		}
		return ok, err
	case "enroll":
		if c.service.live {
			return nil, vaultError{409, "CHANNEL_UNSUPPORTED"}
		}
		var p struct {
			Mode string `json:"custody_mode"`
		}
		if c.decode(&p) != nil || c.task.Ended || (p.Mode != "reusable" && p.Mode != "task_only") {
			return nil, invalidVault
		}
		id, err := db.EnrollSynthetic(c.ctx, c.tx, c.user, c.task.ID, p.Mode, c.now, c.login)
		c.eid = id
		return vaultResponse{"entry_id": id, "synthetic": true, "state": "pending"}, err
	case "bind":
		return c.bind()
	}
	var simulation struct {
		Scenario string `json:"scenario"`
	}
	if c.action == "simulate" {
		if c.decode(&simulation) != nil {
			return nil, invalidVault
		}
	} else if len(c.body) > 0 && c.decode(&struct{}{}) != nil {
		return nil, invalidVault
	}
	if c.bid != "" {
		b, err := db.LockVaultBinding(c.ctx, c.tx, c.task.ID, c.bid, "", c.now)
		if err != nil {
			return nil, err
		}
		c.eid = b.ID
		if c.revision != b.Revision {
			return nil, staleVault
		}
		if b.Live() != c.service.live {
			return nil, missingVault
		}
		if c.action == "detach" {
			_, err = c.tx.ExecContext(c.ctx, "UPDATE task_auth_sessions SET revoked_at=now() WHERE task_id=$1 AND id=$2", c.task.ID, c.bid)
			return ok, err
		}
		if b.Owner != c.user {
			return nil, deniedVault
		}
		if c.action == "simulate" {
			if b.Live() {
				return nil, vaultError{409, "CHANNEL_UNSUPPORTED"}
			}
			return c.simulate(b, simulation.Scenario)
		}
		if c.action != "verify" {
			return nil, deniedVault
		}
		if b.Live() {
			// Live binding verification is handled by vaultVerifyRoute outside
			// this transaction; never fall back to the offline fixture check.
			return nil, vaultError{409, "CHANNEL_UNSUPPORTED"}
		}
		return c.verify(b)
	}
	e, err := db.VaultEntry(c.ctx, c.tx, c.eid, c.user, true, c.now)
	if err != nil {
		return nil, err
	}
	liveMode := c.service != nil && c.service.live
	if e.Live() != liveMode {
		return nil, missingVault
	}
	if c.revision != e.Revision {
		return nil, staleVault
	}
	if c.action == "revoke" {
		if e.EndedAt != nil {
			return nil, conflictVault
		}
		_, err = c.tx.ExecContext(c.ctx, `UPDATE auth_vault_versions SET state='revoked',revoked_at=clock_timestamp(),sealed_ref=NULL,verification_due_at=NULL,epoch=epoch+1
 WHERE entry_id=$1 AND version=$2 AND revoked_at IS NULL`, e.ID, e.Version)
		return ok, err
	}
	var next string
	switch c.action {
	case "suspend":
		if e.State == "suspended" {
			return nil, conflictVault
		}
		next = "suspended"
	case "resume":
		if e.State != "suspended" {
			return nil, conflictVault
		}
		next = "stale"
	default:
		return nil, invalidVault
	}
	result, err := c.tx.ExecContext(c.ctx, `UPDATE auth_vault_versions SET state=$3,epoch=epoch+1,verification_due_at=NULL
 WHERE entry_id=$1 AND version=$2 AND revoked_at IS NULL AND retain_until>clock_timestamp()
 AND (login_until IS NULL OR login_until>clock_timestamp())`, e.ID, e.Version, next)
	if err == nil {
		if n, _ := result.RowsAffected(); n != 1 {
			return nil, conflictVault
		}
	}
	return ok, err
}

type vaultBindRequest struct {
	ID         string    `json:"entry_id"`
	Version    int64     `json:"material_version"`
	Policy     int       `json:"policy_revision"`
	Key        string    `json:"session_key"`
	Operations []string  `json:"allowed_operations"`
	Tools      []string  `json:"allowed_tools"`
	Until      time.Time `json:"binding_until"`
}

func (c *vaultCall) bind() (vaultResponse, error) {
	var p vaultBindRequest
	if c.decode(&p) != nil || !vaultUUID(p.ID) || !av.ValidKey(p.Key) || p.Policy != 1 || len(p.Operations) != 1 || len(p.Tools) != 1 {
		return nil, invalidVault
	}
	e, err := db.VaultEntry(c.ctx, c.tx, p.ID, c.user, true, c.now)
	if err != nil {
		return nil, err
	}
	if c.revision != e.Revision || p.Version != e.Version {
		return nil, staleVault
	}
	syntheticPair := p.Operations[0] == av.Operation && p.Tools[0] == av.Tool
	livePair := p.Operations[0] == av.LiveOperation && p.Tools[0] == av.LiveTool
	liveMode := c.service != nil && c.service.live
	if e.Live() != liveMode {
		return nil, missingVault
	}
	if e.Live() {
		if !livePair {
			return nil, invalidVault
		}
	} else if !syntheticPair {
		return nil, invalidVault
	}
	c.eid = e.ID
	now := c.now
	e.Project(c.task, now)
	if e.Live() {
		allowed, err := c.service.allowedInTask(c.ctx, c.tx, c.task, e)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, vaultError{409, "SCOPE_DENIED"}
		}
	}
	if !e.CanBind {
		return nil, vaultError{409, e.Reason}
	}
	if !p.Until.After(now) || p.Until.After(e.RetainUntil) {
		return nil, invalidVault
	}
	if c.task.Deadline != nil {
		p.Until = av.Earliest(p.Until, *c.task.Deadline)
	}
	if e.LoginUntil != nil {
		p.Until = av.Earliest(p.Until, *e.LoginUntil)
	}
	_, err = c.tx.ExecContext(c.ctx, "UPDATE task_auth_sessions SET revoked_at=now() WHERE task_id=$1 AND revoked_at IS NULL AND binding_until<=now()", c.task.ID)
	if err != nil {
		return nil, err
	}
	id := uuid.NewString()
	result, err := c.tx.ExecContext(c.ctx, `INSERT INTO task_auth_sessions(id,task_id,entry_id,material_version,session_key,granted_by,binding_until)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE $7::timestamptz>clock_timestamp()`, id, c.task.ID, e.ID, e.Version, p.Key, c.user, p.Until)
	if err == nil {
		if n, _ := result.RowsAffected(); n != 1 {
			return nil, conflictVault
		}
	}
	return vaultResponse{"binding_id": id, "synthetic": !e.Live(), "binding_until": p.Until}, err
}

// A bound synthetic session and its independently checked local assertion
// must both be current. No external HTTP or traffic observation can verify it.
func (c *vaultCall) verify(b av.Binding) (vaultResponse, error) {
	now := c.now
	b.Project(c.task, now)
	if !b.CanBind || !now.Before(b.Until) {
		return nil, conflictVault
	}
	// Serialize both budget dimensions across instances.
	if _, err := c.tx.ExecContext(c.ctx, "SELECT pg_advisory_xact_lock(hashtextextended('auth-verify-'||($1::bigint)::text,0))", c.task.ID); err != nil {
		return nil, err
	}
	var taskCount, entryCount int
	var last *time.Time
	err := c.tx.QueryRowContext(c.ctx, `SELECT count(*) FILTER(WHERE task_id=$1),count(*) FILTER(WHERE entry_id=$2),
 max(occurred_at) FILTER(WHERE entry_id=$2) FROM auth_session_events WHERE action='verify' AND reason='OK'
 AND (task_id=$1 OR entry_id=$2) AND occurred_at>=now()-interval '1 hour'`, c.task.ID, c.eid).Scan(&taskCount, &entryCount, &last)
	if err != nil {
		return nil, err
	}
	if taskCount >= av.HourlyBudget || entryCount >= av.HourlyBudget || (last != nil && now.Sub(*last) < av.Cooldown) {
		return nil, vaultError{429, "BUDGET_EXCEEDED"}
	}
	if !b.Proof.Active(now) || !now.Before(b.Until) || !now.Before(b.Proof.Until.Add(-av.Margin)) {
		return nil, conflictVault
	}
	until := av.Earliest(now.Add(av.Freshness), b.RetainUntil, b.Proof.Until)
	if b.LoginUntil != nil {
		until = av.Earliest(until, *b.LoginUntil)
	}
	if !until.After(now.Add(time.Microsecond)) {
		return nil, conflictVault
	}
	result, err := c.tx.ExecContext(c.ctx, `UPDATE auth_vault_versions SET state='verified',verified_at=$3,verification_due_at=$4,epoch=epoch+1
 WHERE entry_id=$1 AND version=$2 AND revoked_at IS NULL AND epoch=$5
 AND clock_timestamp() < $6`, c.eid, b.Version, now, until, b.Epoch, av.Earliest(until, b.Until, b.Proof.Until.Add(-av.Margin)))
	if err != nil {
		return nil, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return nil, staleVault
	}
	return vaultResponse{
		"synthetic": true, "sent": false, "verification": "verified",
		"verification_due_at": until, "state": "verified", "verified": true,
		"reason": "OK", "verified_at": now,
	}, err
}
