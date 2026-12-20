package server

import (
	"context"
	"database/sql"
	"time"

	av "github.com/Autumn-27/artex/internal/authvault"
)

// Closed set of operator-controlled demonstrations. No request or endpoint
// fields, caller-provided claims, automatic verification or raw responses.
func offlineOutcome(scenario string) (av.Outcome, bool) {
	switch scenario {
	case "unauthorized":
		return av.Outcome{Status: 401}, true
	case "signed_out":
		return av.Outcome{Status: 200, SignedOut: true}, true
	case "login_redirect":
		return av.Outcome{Status: 302, LoginRedirect: true}, true
	case "forbidden":
		return av.Outcome{Status: 403}, true
	case "proxy_failure":
		return av.Outcome{Status: 407}, true
	case "throttled":
		return av.Outcome{Status: 429}, true
	case "server_error":
		return av.Outcome{Status: 503}, true
	case "timeout":
		return av.Outcome{}, true
	case "cookie_removed":
		return av.Outcome{SessionCleared: true}, true
	case "wrong_identity":
		return av.Outcome{IdentityMismatch: true}, true
	case "issuer_revoke":
		return av.Outcome{AuthorityRevoked: true}, true
	default:
		return av.Outcome{}, false
	}
}

// Caller holds the binding, entry and version locks. The existing epoch
// trigger invalidates all leases of this version in this transaction.
func applyOfflineOutcome(ctx context.Context, tx *sql.Tx, task int64, b av.Binding, now time.Time, o av.Outcome) (av.Decision, error) {
	d := b.Reassess(now, o)
	if d.State == b.State {
		return d, nil
	}
	result, err := tx.ExecContext(ctx, `UPDATE auth_vault_versions SET
   state=$4,epoch=epoch+1,verification_due_at=NULL,
   revoked_at=CASE WHEN $4='stale' THEN NULL ELSE clock_timestamp() END,
   sealed_ref=CASE WHEN $4='stale' THEN sealed_ref ELSE NULL END
 WHERE entry_id=$1 AND version=$2 AND epoch=$3 AND state='verified' AND revoked_at IS NULL`, b.ID, b.Version, b.Epoch, d.State)
	if err != nil {
		return d, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return d, staleVault
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_session_events(entry_id,task_id,action,reason)
    VALUES($1,$2,'runtime_change',$3)`, b.ID, task, d.Reason)
	return d, err
}

func (c *vaultCall) simulate(b av.Binding, scenario string) (vaultResponse, error) {
	o, ok := offlineOutcome(scenario)
	if !ok {
		return nil, invalidVault
	}
	now := c.now
	if !c.task.Running || !now.Before(b.Until) || b.State != "verified" ||
		(c.task.Deadline != nil && !now.Before(*c.task.Deadline)) {
		return nil, conflictVault
	}
	d, err := applyOfflineOutcome(c.ctx, c.tx, c.task.ID, b, now, o)
	if err != nil {
		return nil, err
	}
	return vaultResponse{"synthetic": true, "sent": false, "state": d.State, "reason": d.Reason}, nil
}
