package server

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/google/uuid"
)

// A context is tied to the admission epoch and immutable binding IDs. A new
// task grant must never change the meaning of an alias in a running worker.
type vaultRun struct {
	v           *vaultService
	task, epoch int64
	aliases     map[string]string
	claim       string
	mu          sync.RWMutex
	ended       map[string]bool
}

func (m *Manager) withVault(ctx context.Context, task, claim string) context.Context {
	if m == nil || m.vault == nil {
		return ctx
	}
	locked := agent.WithAuthVault(ctx, nil)
	id, err := strconv.ParseInt(task, 10, 64)
	if !m.vault.protectsInstance() && (err != nil || id <= 0) {
		return ctx
	}
	if !m.vault.enabled || err != nil || id <= 0 {
		return locked
	}
	run, err := m.vault.scope(ctx, id)
	if err != nil {
		return locked
	}
	// Keep real accounts and the offline tools separate. A simulation only
	// opts in the workers of tasks with an explicit, live test binding.
	if !m.vault.protectsInstance() && !m.vault.live && len(run.aliases) == 0 {
		return ctx
	}
	run.claim = claim
	if m.vault.live {
		return agent.WithLiveAuthVault(ctx, run)
	}
	return agent.WithAuthVault(ctx, run)
}
func (v *vaultService) scope(ctx context.Context, id int64) (*vaultRun, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := v.pg.QueryContext(ctx, `SELECT t.auth_epoch,b.session_key,b.id::text
 FROM tasks t LEFT JOIN task_auth_sessions b ON b.task_id=t.id AND b.revoked_at IS NULL AND b.binding_until>now()
 AND EXISTS (SELECT 1 FROM auth_vault_entries e WHERE e.id=b.entry_id AND (e.source_kind<>'synthetic')=$2)
 WHERE t.id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL`, id, v.live)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	x := &vaultRun{v: v, task: id, aliases: map[string]string{}, ended: map[string]bool{}}
	for rows.Next() {
		var alias, bid sql.NullString
		if err := rows.Scan(&x.epoch, &alias, &bid); err != nil {
			return nil, err
		}
		if alias.Valid && bid.Valid {
			x.aliases[alias.String] = bid.String
		}
	}
	return x, rows.Err()
}
func (r *vaultRun) ListAuthSessions(ctx context.Context, id int64) ([]agent.AuthSessionSummary, error) {
	if !r.v.enabled || id != r.task || agent.RunInfoFrom(ctx).TaskID != r.task {
		return nil, deniedVault
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := r.v.pg.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t, err := loadVaultTask(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if t.Epoch != r.epoch || !t.Running {
		return nil, nil
	}
	list, err := r.v.bindings(ctx, tx, t, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := []agent.AuthSessionSummary{}
	for _, b := range list {
		if r.aliasOf(b.Key) != b.BindingID {
			continue
		}
		out = append(out, agent.AuthSessionSummary{SessionKey: b.Key, Verified: b.State == "verified", Usable: b.Usable, Reason: b.Reason, UsableUntil: b.UseUntil,
			Origin: b.Origin, Host: b.Host, AuthKind: b.AuthKind, ActorRef: b.Actor, State: b.State, Live: b.Live()})
	}
	return out, tx.Commit()
}

func (r *vaultRun) ReadSyntheticProfile(ctx context.Context, ri agent.RunInfo, key string) (agent.SyntheticProfileResult, error) {
	var result agent.SyntheticProfileResult
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.ended[ri.RunID] || r.claim == "" {
		return agent.SyntheticProfileResult{Reason: "RUN_ENDED"}, nil
	}
	if !r.v.enabled || ri.TaskID != r.task || ri != agent.RunInfoFrom(ctx) || ri.IntentID <= 0 || !vaultUUID(ri.RunID) || ri.SessionID != "" || !av.ValidKey(key) {
		return agent.SyntheticProfileResult{Reason: "OPERATION_DENIED"}, nil
	}
	runDeadline, hasDeadline := ctx.Deadline()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := r.v.pg.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	c := vaultCall{ctx: ctx, tx: tx, action: "synthetic_read"}
	finish := func(reason string) (agent.SyntheticProfileResult, error) {
		if err := c.audit(reason); err != nil {
			return agent.SyntheticProfileResult{}, err
		}
		if err := tx.Commit(); err != nil {
			return agent.SyntheticProfileResult{}, err
		}
		result.Reason = reason
		result.Allowed = reason == "OK"
		return result, nil
	}
	t, err := loadVaultTask(ctx, tx, ri.TaskID)
	if err != nil {
		return result, err
	}
	c.task = t
	if !t.Running || r.epoch != t.Epoch {
		return finish("RUN_ENDED")
	}
	// Independently confirm that the worker owns a live intent on this task.
	var active int64
	err = tx.QueryRowContext(ctx, `SELECT n.id FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
 WHERE t.id=$1 AND n.exploration_id=$2 AND n.id=$3 AND n.kind='intent' AND n.state='running' AND n.unclaim_token=$4 FOR SHARE OF n`, t.ID, ri.ExplorationID, ri.IntentID, r.claim).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return finish("RUN_ENDED")
	}
	if err != nil {
		return result, err
	}
	if r.aliasOf(key) == "" {
		return finish("BINDING_REQUIRED")
	}
	now := time.Now().UTC()
	b, err := db.LockVaultBinding(ctx, tx, t.ID, "", key, now)
	if errors.Is(err, sql.ErrNoRows) {
		return finish("BINDING_REQUIRED")
	}
	if err != nil {
		return result, err
	}
	if r.aliasOf(key) != b.BindingID {
		return finish("VERSION_CHANGED")
	}
	if b.Live() {
		return finish("OPERATION_DENIED")
	}
	c.eid = b.ID
	_, manage, err := r.v.access(ctx, tx, b.Grantor, t.ID)
	if err != nil {
		return result, err
	}
	if manage && b.Grantor == b.Owner && b.State == "verified" {
		d, err := applyOfflineOutcome(ctx, tx, t.ID, b, now, av.Outcome{})
		if err != nil {
			return result, err
		}
		b.State = d.State
	}
	b.Decide(t, now, manage && b.Grantor == b.Owner)
	result.Verified = b.State == "verified"
	if !b.Usable {
		return finish(b.Reason)
	}
	until := av.Earliest(b.UseUntil, now.Add(av.Freshness))
	if hasDeadline {
		until = av.Earliest(until, runDeadline)
	}
	// The only effect of this test operation is the lease and an audit receipt.
	// No profile contents, header values, URLs or grants cross this boundary.
	_, err = tx.ExecContext(ctx, `UPDATE auth_run_leases SET revoked_at=now()
 WHERE run_id=$1 AND binding_id=$2 AND revoked_at IS NULL AND lease_until<=clock_timestamp()`, ri.RunID, b.BindingID)
	if err != nil {
		return result, err
	}
	var lease string
	err = tx.QueryRowContext(ctx, `INSERT INTO auth_run_leases(id,task_id,binding_id,run_id,intent_id,task_epoch,version_epoch,lease_until)
 SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE $8::timestamptz>clock_timestamp()
 ON CONFLICT(run_id,binding_id) WHERE revoked_at IS NULL DO UPDATE
 SET lease_until=LEAST(auth_run_leases.lease_until,EXCLUDED.lease_until)
 WHERE auth_run_leases.intent_id=EXCLUDED.intent_id AND auth_run_leases.task_epoch=EXCLUDED.task_epoch
 AND auth_run_leases.version_epoch=EXCLUDED.version_epoch AND auth_run_leases.lease_until>clock_timestamp()
 RETURNING id::text`, uuid.NewString(), t.ID, b.BindingID, ri.RunID, ri.IntentID, t.Epoch, b.Epoch, until).Scan(&lease)
	if errors.Is(err, sql.ErrNoRows) {
		return finish("RUN_ENDED")
	}
	if err != nil {
		return result, err
	}
	return finish("OK")
}
func (r *vaultRun) EndAuthRun(ctx context.Context, ri agent.RunInfo) error {
	if r.task != ri.TaskID || !vaultUUID(ri.RunID) {
		return deniedVault
	}
	r.mu.Lock()
	r.ended[ri.RunID] = true
	r.mu.Unlock()
	_, err := r.v.pg.ExecContext(ctx, `UPDATE auth_run_leases SET revoked_at=now()
 WHERE task_id=$1 AND run_id=$2 AND intent_id=$3 AND revoked_at IS NULL`, ri.TaskID, ri.RunID, ri.IntentID)
	return err
}
