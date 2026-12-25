package server

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Autumn-27/artex/db"
)

// All checks here are deny-only. A previously issued snapshot cannot grant
// access after its lease, task, binding or version is no longer current.
func (r *vaultRun) leaseCurrent(ctx context.Context, tx *sql.Tx, p *managedPlan) (bool, error) {
	if p == nil || !time.Now().Before(p.until) || r.task != p.taskID || !r.v.live || !r.v.enabled {
		return false, nil
	}
	r.mu.RLock()
	ended := r.ended[p.runID]
	r.mu.RUnlock()
	if ended {
		return false, nil
	}
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT true FROM auth_run_leases l
 JOIN tasks t ON t.id=l.task_id
 JOIN task_auth_sessions b ON b.id=l.binding_id AND b.task_id=t.id
 JOIN auth_vault_entries e ON e.id=b.entry_id
 JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 JOIN users u ON u.id=e.owner_user_id
 JOIN exploration_nodes n ON n.exploration_id=t.exploration_id AND n.id=l.intent_id
 WHERE l.id=$1 AND l.run_id=$2 AND l.intent_id=$3 AND l.task_id=$4 AND l.binding_id=$5
 AND e.id=$6 AND e.current_version=$7 AND e.current_version=b.material_version
 AND v.epoch=$8 AND l.version_epoch=v.epoch AND l.task_epoch=t.auth_epoch AND t.auth_epoch=$9
 AND n.kind='intent' AND n.state='running' AND n.unclaim_token=$10
 AND t.status='running' AND NOT t.paused AND NOT t.queued AND t.archived_at IS NULL AND t.deleted_at IS NULL
 AND e.source_kind<>'synthetic' AND b.granted_by=u.id AND u.disabled_at IS NULL
 AND v.state='verified' AND v.revoked_at IS NULL AND v.verification_due_at IS NOT NULL
 AND l.revoked_at IS NULL AND b.revoked_at IS NULL
 AND LEAST(v.credential_expires_at,v.retain_until,v.login_until,v.verification_due_at,
 b.binding_until,l.lease_until,t.deadline_at)>clock_timestamp()
 FOR SHARE OF t,n,b,e,v,l,u`, p.leaseID, p.runID, p.intentID, p.taskID, p.binding.BindingID, p.entry.ID, p.entry.Version, p.entry.Epoch, p.taskEpoch, r.claim).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return r.v.allowedInTask(ctx, tx, p.task, p.entry)
}

func (r *vaultRun) checkLease(ctx context.Context, p *managedPlan) bool {
	tx, err := r.v.pg.BeginTx(ctx, nil)
	if err != nil {
		return false
	}
	defer tx.Rollback()
	ok, err := r.leaseCurrent(ctx, tx, p)
	return err == nil && ok && tx.Commit() == nil
}

// Recheck the immutable contract and binding before accepting an in-flight
// verdict. Changing the contract also invalidates the version in PostgreSQL.
func (v *vaultService) verificationCurrent(ctx context.Context, tx *sql.Tx, p *vaultVerifyPlan) (bool, error) {
	return v.verificationCurrentAtEpoch(ctx, tx, p, p.entry.Epoch)
}

func (v *vaultService) verificationCurrentAtEpoch(ctx context.Context, tx *sql.Tx, p *vaultVerifyPlan, expectedEpoch int64) (bool, error) {
	if !v.live || !v.enabled || !v.isAdmin(p.owner) || !vaultUUID(p.contract.ID) {
		return false, nil
	}
	denied, err := db.VaultHostDenied(ctx, tx, v.adminIDs(), p.entry.Origin, p.entry.Host)
	if err != nil {
		return false, err
	}
	if denied {
		return false, nil
	}
	var current bool
	err = tx.QueryRowContext(ctx, `SELECT true FROM auth_vault_entries e
 JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 JOIN auth_vault_origins o ON o.owner_user_id=e.owner_user_id AND ((o.host_only=true AND o.host=e.host) OR (o.host_only=false AND o.origin=e.origin))
 JOIN users u ON u.id=o.owner_user_id
 WHERE e.id=$1 AND e.owner_user_id=$2 AND e.current_version=$3 AND v.epoch=$4
 AND o.id=$5 AND o.revision=$6 AND u.disabled_at IS NULL
 AND e.source_kind<>'synthetic' AND v.revoked_at IS NULL AND v.state IN ('pending','stale','verified')
 AND LEAST(v.login_until,v.retain_until,v.credential_expires_at)>clock_timestamp()
 FOR SHARE OF e,v,o,u`, p.entry.ID, p.owner, p.entry.Version, expectedEpoch, p.contract.ID, p.contract.Revision).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || !current || p.taskID == 0 {
		return current, err
	}
	t, err := loadVaultTask(ctx, tx, p.taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || t.Ended || t.Epoch != p.taskEpoch {
		return false, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT true FROM task_auth_sessions
 WHERE id=$1 AND task_id=$2 AND entry_id=$3 AND material_version=$4 AND revoked_at IS NULL AND binding_until>clock_timestamp() FOR SHARE`,
		p.bindingID, t.ID, p.entry.ID, p.entry.Version).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return v.allowedInTask(ctx, tx, t, p.entry)
}
