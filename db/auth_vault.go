package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/internal/authvault"
	"github.com/google/uuid"
)

// Bind immutable fixture properties inside the authenticated envelope.
func vaultMarker(e authvault.Entry) string {
	scope := int64(0)
	if e.Mode == "task_only" {
		scope = e.Source
	}
	marker := fmt.Sprintf("synthetic/v2/%s/%d/%d/%s/%d/%d/%d", e.ID, e.Version, e.Owner, e.Mode, scope, e.Expires.UnixMicro(), e.RetainUntil.UnixMicro())
	if e.LoginRef != "" {
		marker += "/login/" + e.LoginRef
	}
	return marker
}

// EnrollmentLogin is derived from the authenticated principal only. Never
// deserialize it from a management request or give it to the worker.
type EnrollmentLogin struct {
	SessionID string
	ExpiresAt time.Time
}

var ErrEnrollmentLogin = errors.New("inactive enrollment login")

func EnrollSynthetic(ctx context.Context, tx *sql.Tx, owner, task int64, mode string, now time.Time, login EnrollmentLogin) (string, error) {
	if mode != "task_only" && mode != "reusable" {
		return "", errors.New("unsupported custody")
	}
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return "", err
	}
	expiry := now.UTC().Truncate(time.Microsecond).Add(authvault.Lifetime)
	e := authvault.Entry{ID: uuid.NewString(), Version: 1, Owner: owner, Source: task, Mode: mode, Expires: expiry, RetainUntil: expiry}
	if login.SessionID == "" || !now.Before(login.ExpiresAt) {
		return "", ErrEnrollmentLogin
	}
	// Lock the exact login across enrollment, including any concurrent logout.
	var deadline time.Time
	err := tx.QueryRowContext(ctx, `UPDATE user_sessions SET vault_lifetime=COALESCE(vault_lifetime,gen_random_uuid())
 WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND LEAST(expires_at,$3::timestamptz)>clock_timestamp()
 RETURNING vault_lifetime::text,LEAST(expires_at,$3::timestamptz)`, login.SessionID, owner, login.ExpiresAt).Scan(&e.LoginRef, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrEnrollmentLogin
	}
	if err != nil {
		return "", err
	}
	if !now.Before(deadline) {
		return "", ErrEnrollmentLogin
	}
	e.LoginUntil = &deadline
	versionID := uuid.NewString()
	marker, digest, err := newSyntheticEvidence(e, versionID, now)
	if err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO auth_vault_entries(id,owner_user_id,source_task_id,custody_mode)
 VALUES($1,$2,$3,$4)`, e.ID, owner, task, mode); err != nil {
		return "", err
	}
	// The principal's deadline can be earlier than the session row's.
	// Lock waits and encryption must not allow a late enrollment to commit.
	result, err := tx.ExecContext(ctx, `INSERT INTO auth_vault_versions(id,entry_id,version,state,sealed_ref,credential_expires_at,retain_until,login_ref,login_until)
 SELECT $1,$2,1,'pending',$3,$4,$4,$5,$6 WHERE $6::timestamptz>clock_timestamp()`, versionID, e.ID, marker, expiry, e.LoginRef, deadline)
	if err != nil {
		return "", err
	}
	if n, err := result.RowsAffected(); err != nil {
		return "", err
	} else if n != 1 {
		return "", ErrEnrollmentLogin
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_synthetic_sessions(version_id,session_digest,authenticated,expires_at)
 VALUES ($1,$2,true,$3)`, versionID, digest, expiry)
	return e.ID, err
}

const vaultProjection = `e.id::text,e.revision,e.current_version,e.custody_mode,e.owner_user_id,
 COALESCE(e.source_task_id,0),v.state,e.created_at,v.revoked_at,v.verified_at,v.verification_due_at,v.retain_until,
 v.credential_expires_at,v.epoch,COALESCE(v.login_ref::text,''),v.login_until,v.id::text,COALESCE(v.sealed_ref,''),
 COALESCE(e.source_kind,'synthetic'),COALESCE(e.auth_kind,'cookie'),COALESCE(e.origin,''),COALESCE(e.host,''),
 COALESCE(e.source_ref,''),COALESCE(e.identity_key,''),COALESCE(e.fingerprint,''),COALESCE(e.label,''),
 e.extracted_at,e.last_seen_at,COALESCE(e.actor_ref,''),
 e.source_kind<>'synthetic' AND e.custody_mode='reusable' AND e.reuse_approved_version IS DISTINCT FROM e.current_version,
 s.session_digest,COALESCE(s.authenticated,false),s.expires_at,s.revoked_at IS NOT NULL`
const vaultSource = ` FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 LEFT JOIN auth_synthetic_sessions s ON s.version_id=v.id `

type vaultScanner interface{ Scan(...any) error }

func scanVault(row vaultScanner, now time.Time, e *authvault.Entry, more ...any) error {
	var versionID, marker string
	var session issuerSession
	var expires *time.Time
	args := []any{&e.ID, &e.Revision, &e.Version, &e.Mode, &e.Owner, &e.Source, &e.State, &e.CreatedAt, &e.EndedAt, &e.VerifiedAt, &e.Due, &e.RetainUntil, &e.Expires, &e.Epoch, &e.LoginRef, &e.LoginUntil, &versionID, &marker,
		&e.SourceKind, &e.AuthKind, &e.Origin, &e.Host, &e.SourceRef, &e.IdentityKey, &e.Fingerprint, &e.Label, &e.ExtractedAt, &e.LastSeenAt, &e.Actor, &e.ReuseReviewRequired}
	args = append(args, &session.digest, &session.authenticated, &expires, &session.revoked)
	if err := row.Scan(append(args, more...)...); err != nil {
		return err
	}
	if expires != nil {
		session.expires = *expires
	}
	if e.Live() {
		inspectLive(e, versionID, marker)
	} else {
		inspectSynthetic(e, versionID, marker, session, now)
	}
	return nil
}
func VaultEntry(ctx context.Context, tx *sql.Tx, id string, owner int64, lock bool, now time.Time) (e authvault.Entry, err error) {
	q := "SELECT " + vaultProjection + vaultSource + "WHERE e.id=$1 AND e.owner_user_id=$2"
	if lock {
		q += " FOR UPDATE OF e,v"
	}
	err = scanVault(tx.QueryRowContext(ctx, q, id, owner), now, &e)
	return
}

func VaultEntries(ctx context.Context, tx *sql.Tx, owner int64, now time.Time, after *string) ([]authvault.Entry, error) {
	return VaultEntriesInMode(ctx, tx, owner, now, after, false, false)
}

// Apply the mode filter before pagination and opening any encrypted column.
func VaultEntriesInMode(ctx context.Context, tx *sql.Tx, owner int64, now time.Time, after *string, live, ended bool) ([]authvault.Entry, error) {
	if !ended {
		return vaultPage(ctx, tx, now, `
 WHERE e.owner_user_id=$1 AND v.revoked_at IS NULL AND ($2::uuid IS NULL OR e.id>$2)
 AND (e.source_kind<>'synthetic')=$3
 ORDER BY e.id`, owner, after, live)
	}
	return vaultPage(ctx, tx, now, `
 WHERE e.owner_user_id=$1 AND v.revoked_at>$3::timestamptz-interval '30 days'
 AND (e.source_kind<>'synthetic')=$4
 AND ($2::uuid IS NULL OR (v.revoked_at,e.id)<(
   SELECT pv.revoked_at,pe.id FROM auth_vault_entries pe JOIN auth_vault_versions pv
   ON pv.entry_id=pe.id AND pv.version=pe.current_version WHERE pe.id=$2 AND pe.owner_user_id=$1
   AND (pe.source_kind<>'synthetic')=$4
 ))
 ORDER BY v.revoked_at DESC,e.id DESC`, owner, after, now, live)
}

func vaultPage(ctx context.Context, tx *sql.Tx, now time.Time, filter string, args ...any) ([]authvault.Entry, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+vaultProjection+vaultSource+filter+" LIMIT 101", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []authvault.Entry{}
	for rows.Next() {
		var e authvault.Entry
		if err := scanVault(rows, now, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

const bindingProjection = `SELECT ` + vaultProjection + `,b.id::text,b.session_key,b.binding_until,b.granted_by` + vaultSource + `
 JOIN task_auth_sessions b ON b.entry_id=e.id AND b.material_version=v.version
 WHERE b.task_id=$1 AND b.revoked_at IS NULL`

func scanBinding(row vaultScanner, now time.Time) (b authvault.Binding, err error) {
	err = scanVault(row, now, &b.Entry, &b.BindingID, &b.Key, &b.Until, &b.Grantor)
	return
}
func VaultBindings(ctx context.Context, tx *sql.Tx, task int64, now time.Time) ([]authvault.Binding, error) {
	return VaultBindingsInMode(ctx, tx, task, now, false)
}
func VaultBindingsInMode(ctx context.Context, tx *sql.Tx, task int64, now time.Time, live bool) ([]authvault.Binding, error) {
	rows, err := tx.QueryContext(ctx, bindingProjection+" AND (e.source_kind<>'synthetic')=$2 ORDER BY b.session_key", task, live)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []authvault.Binding{}
	for rows.Next() {
		b, err := scanBinding(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
func LockVaultBinding(ctx context.Context, tx *sql.Tx, task int64, id, key string, now time.Time) (authvault.Binding, error) {
	return scanBinding(tx.QueryRowContext(ctx, bindingProjection+`
 AND (($2<>'' AND b.id::text=$2) OR ($3<>'' AND b.session_key=$3)) FOR UPDATE OF e,v,b`, task, id, key), now)
}

// Maintenance is idempotent. Request-time checks never rely on this sweep.
func (d *DB) SweepVault(ctx context.Context) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		// Closing the version also closes all bindings and leases. Emit the
		// specific cause even when no worker observes the transition.
		`WITH closed AS (
 UPDATE auth_vault_versions SET
   state=CASE WHEN login_until<=now() OR credential_expires_at<=now() THEN 'expired' ELSE 'retention_ended' END,
   revoked_at=now(),sealed_ref=NULL,verification_due_at=NULL,epoch=epoch+1
 WHERE revoked_at IS NULL AND (login_until<=now() OR retain_until<=now() OR credential_expires_at<=now())
 RETURNING entry_id,login_until,credential_expires_at
) INSERT INTO auth_session_events(entry_id,action,reason)
 SELECT entry_id,'sweep',CASE WHEN login_until<=now() THEN 'LOGIN_EXPIRED'
    WHEN credential_expires_at<=now() THEN 'LIFETIME_ENDED' ELSE 'RETENTION_ENDED' END FROM closed`,
		`WITH ended AS (
 UPDATE auth_vault_versions v SET
   state=CASE WHEN s.revoked_at IS NOT NULL THEN 'revoked' WHEN NOT s.authenticated THEN 'invalid' ELSE 'expired' END,
   revoked_at=now(),sealed_ref=NULL,verification_due_at=NULL,epoch=v.epoch+1
 FROM auth_synthetic_sessions s WHERE v.id=s.version_id AND v.revoked_at IS NULL
 AND (s.revoked_at IS NOT NULL OR NOT s.authenticated OR s.expires_at<=now())
 RETURNING v.entry_id,v.state
) INSERT INTO auth_session_events(entry_id,action,reason)
 SELECT entry_id,'sweep',CASE state WHEN 'revoked' THEN 'ISSUER_REVOKED'
    WHEN 'invalid' THEN 'INVALID_EVIDENCE' ELSE 'LIFETIME_ENDED' END FROM ended`,
		`WITH elapsed AS (
 UPDATE auth_vault_versions SET state='stale',verification_due_at=NULL,epoch=epoch+1
 WHERE state='verified' AND verification_due_at<=now() RETURNING entry_id
) INSERT INTO auth_session_events(entry_id,action,reason)
 SELECT entry_id,'sweep','EVIDENCE_STALE' FROM elapsed`,
		`UPDATE task_auth_sessions SET revoked_at=now() WHERE revoked_at IS NULL AND binding_until<=now()`,
		`UPDATE auth_vault_acquisitions SET status='expired',decided_at=now() WHERE status='pending' AND expires_at<=now()`,
		`DELETE FROM auth_run_leases WHERE revoked_at IS NOT NULL OR lease_until<=now()`,
		`DELETE FROM auth_request_log WHERE created_at<now()-interval '24 hours'`,
		`DELETE FROM auth_session_events WHERE occurred_at<now()-interval '30 days'`,
		`DELETE FROM auth_vault_cookie_anchors a USING auth_vault_entries e, auth_vault_versions v
 WHERE a.entry_id=e.id AND v.entry_id=e.id AND v.version=e.current_version AND v.revoked_at IS NOT NULL`,
		`DELETE FROM auth_vault_entry_fingerprints fp USING auth_vault_entries e, auth_vault_versions v
 WHERE fp.entry_id=e.id AND v.entry_id=e.id AND v.version=e.current_version
 AND v.revoked_at IS NOT NULL AND v.revoked_at<now()-interval '30 days'`,
		`DELETE FROM auth_observations WHERE observed_at<=now()-interval '24 hours'`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return tx.Commit()
}
