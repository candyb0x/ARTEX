package db

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVaultMarkerRowAuthentication(t *testing.T) {
	box := activeSecretBox.Load()
	row := vaultMarkerRow{uuid.NewString(), uuid.NewString(), 3}
	marker, err := box.sealMarker(row, "offline-test")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := box.openMarker(row, marker); err != nil || p != "offline-test" {
		t.Fatal("original marker no longer authenticates")
	}
	for _, wrong := range []vaultMarkerRow{
		{uuid.NewString(), row.entry, row.version},
		{row.id, uuid.NewString(), row.version},
		{row.id, row.entry, row.version + 1},
	} {
		if p, err := box.openMarker(wrong, marker); err != errVaultMarker || p != "" {
			t.Fatal("accepted a different version row or exposed internal details")
		}
	}
	old, err := box.seal(colVaultMarker, "offline-test")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"offline-test", old, boundMarkerPrefix + strings.TrimPrefix(old, secretPrefix), marker[:len(marker)-2]} {
		if p, err := box.openMarker(row, bad); err != errVaultMarker || p != "" {
			t.Fatal("ordinary read accepted an unauthenticated marker")
		}
	}
}

func TestVaultOfflineEvidenceUpgrade(t *testing.T) {
	dsn := scratchDSN(t, "offline_upgrade")
	d, err := openWithMigrations(dsn, migrationsThrough(t, 38))
	if err != nil {
		t.Fatal(err)
	}
	entry, version := uuid.NewString(), uuid.NewString()
	func() {
		defer d.Close()
		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec(`INSERT INTO auth_vault_entries(id,owner_user_id,custody_mode)
		  SELECT $1,id,'reusable' FROM users WHERE username='ARTEX'`, entry); err != nil {
			t.Fatal(err)
		}
		old, err := sealSecret(colVaultMarker, "synthetic/v1/legacy")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(`INSERT INTO auth_vault_versions(id,entry_id,version,state,sealed_ref,verified_at,verification_due_at,credential_expires_at,retain_until)
		   VALUES($1,$2,1,'verified',$3,now(),now()+interval '1 minute',now()+interval '2 hours',now()+interval '1 hour')`, version, entry, old); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}()
	updated, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer updated.Close()
	var state string
	var epoch int
	if err = updated.QueryRow("SELECT state,epoch FROM auth_vault_versions WHERE id=$1", version).Scan(&state, &epoch); err != nil || state != "suspended" || epoch != 2 {
		t.Fatalf("upgrade: %q %d %v", state, epoch, err)
	}
	var issued int
	if err = updated.QueryRow("SELECT count(*) FROM auth_synthetic_sessions").Scan(&issued); err != nil || issued != 0 {
		t.Fatal("legacy fixture became trusted", err)
	}
}

func TestVaultLifecycleAuditUpgrade(t *testing.T) {
	prevBox, prevTrace := activeSecretBox.Load(), trafficTraceKey.Load()
	t.Cleanup(func() { activeSecretBox.Store(prevBox); trafficTraceKey.Store(prevTrace) })
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	dsn := scratchDSN(t, "vault_audit")
	previous, err := openWithMigrations(dsn, migrationsThrough(t, 40))
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	login := EnrollmentLogin{SessionID: uuid.NewString(), ExpiresAt: now.Add(24 * time.Hour)}
	var owner int64
	if err := previous.QueryRow("SELECT id FROM users WHERE username='ARTEX'").Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if _, err := previous.CreateSession(login.SessionID, owner, login.ExpiresAt, "upgrade", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	task, err := previous.CreateTask("upgrade", "local fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := previous.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	id, err := EnrollSynthetic(ctx, tx, owner, task.ID, "task_only", now, login)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// Simulate the exact column-only encryption shipped before row binding.
	var sealed string
	var row vaultMarkerRow
	if err := previous.QueryRow("SELECT id::text,entry_id::text,version,sealed_ref FROM auth_vault_versions WHERE entry_id=$1", id).Scan(&row.id, &row.entry, &row.version, &sealed); err != nil {
		t.Fatal(err)
	}
	plain, err := prevBox.openMarker(row, sealed)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := prevBox.seal(colVaultMarker, plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := previous.Exec("UPDATE auth_vault_versions SET sealed_ref=$1 WHERE id=$2", legacy, row.id); err != nil {
		t.Fatal(err)
	}
	previous.Close()
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	assertReopenIsNoop(t, dsn, assertEmbeddedApplied(t, d))
	var first string
	for range 2 {
		if err := d.InitSecrets(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		var current string
		var epoch, revision int64
		if err := d.QueryRow(`SELECT v.sealed_ref,v.epoch,e.revision FROM auth_vault_versions v
 JOIN auth_vault_entries e ON e.id=v.entry_id WHERE v.id=$1`, row.id).Scan(&current, &epoch, &revision); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(current, boundMarkerPrefix) || (first != "" && current != first) || epoch != 1 || revision != 1 {
			t.Fatal("startup failed to bind the old marker exactly once or changed authorization")
		}
		first = current
	}
	check := func(want time.Time, expectedEvents int) {
		t.Helper()
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		e, err := VaultEntry(ctx, tx, id, owner, false, now)
		if err != nil || !e.Present || e.State != "pending" || e.LoginUntil == nil || !e.LoginUntil.Equal(want) {
			t.Fatal("upgrade changed the grant or extended its deadline", err)
		}
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM auth_session_events WHERE entry_id=$1 AND reason='LOGIN_SHORTENED'", id).Scan(&n); err != nil || n != expectedEvents {
			t.Fatalf("expected %d shortening events, got %d: %v", expectedEvents, n, err)
		}
	}
	check(login.ExpiresAt, 0)
	earlier := now.Add(time.Hour)
	for _, deadline := range []time.Time{earlier, login.ExpiresAt} {
		if _, err := d.Exec("UPDATE user_sessions SET expires_at=$1 WHERE id=$2", deadline, login.SessionID); err != nil {
			t.Fatal(err)
		}
		check(earlier, 1)
	}
}

func TestVaultSyntheticLifecycle(t *testing.T) {
	ctx := context.Background()
	d, err := Open(scratchDSN(t, "synthetic"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// scratchDSN's cleanup expects the database to be closed first.
	t.Cleanup(func() { d.Close() })
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	exec := func(q string, a ...any) { t.Helper(); _, e := d.Exec(q, a...); must(e) }
	a, e := d.CreateTask("source", "mock", nil, 0, 0)
	must(e)
	var owner int64
	must(d.QueryRow("SELECT id FROM users WHERE username='ARTEX'").Scan(&owner))
	now := time.Now()
	login := EnrollmentLogin{SessionID: uuid.NewString(), ExpiresAt: now.Add(24 * time.Hour)}
	_, e = d.CreateSession(login.SessionID, owner, login.ExpiresAt, "local owner", "127.0.0.1")
	must(e)
	tx, e := d.Begin()
	must(e)
	defer tx.Rollback()
	one, e := EnrollSynthetic(ctx, tx, owner, a.ID, "task_only", now, login)
	must(e)
	shared, e := EnrollSynthetic(ctx, tx, owner, a.ID, "reusable", now, login)
	must(e)
	old, e := EnrollSynthetic(ctx, tx, owner, a.ID, "reusable", now.Add(-9*time.Hour), login)
	must(e)
	must(tx.Commit())
	check := func(id string, present bool, state string) {
		t.Helper()
		tx, e := d.Begin()
		must(e)
		defer tx.Rollback()
		row, e := VaultEntry(ctx, tx, id, owner, false, now)
		must(e)
		if row.Present != present || row.State != state {
			t.Fatalf("present=%t state=%s", row.Present, row.State)
		}
	}
	check(shared, true, "pending")
	check(one, true, "pending")
	prevBox, prevTrace := activeSecretBox.Load(), trafficTraceKey.Load()
	t.Cleanup(func() { activeSecretBox.Store(prevBox); trafficTraceKey.Store(prevTrace) })
	next := make([]byte, 32)
	_, e = rand.Read(next)
	must(e)
	_, _, e = d.RotateSecretKey(ctx, testSecretKey, next, false)
	must(e)
	check(shared, true, "pending")
	check(one, true, "pending")
	var swapped string
	must(d.QueryRow("SELECT sealed_ref FROM auth_vault_versions WHERE entry_id=$1", shared).Scan(&swapped))
	exec("UPDATE auth_vault_versions SET sealed_ref=$1 WHERE entry_id=$2", swapped, one)
	check(one, false, "pending")
	if n, _, err := d.RotateSecretKey(ctx, next, testSecretKey, true); n != 0 || !errors.Is(err, errVaultMarker) {
		t.Fatal("rotation accepted a swapped marker")
	}
	var after string
	must(d.QueryRow("SELECT sealed_ref FROM auth_vault_versions WHERE entry_id=$1", shared).Scan(&after))
	if swapped != after {
		t.Fatal("failed rotation changed another row")
	}
	check(shared, true, "pending")
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(next))
	if err := d.InitSecrets(t.TempDir()); !errors.Is(err, errVaultMarker) || strings.Contains(err.Error(), one) || strings.Contains(err.Error(), swapped) {
		t.Fatal("tampered row was accepted at startup or exposed in diagnostics")
	}
	must(d.SweepVault(ctx))
	must(d.SweepVault(ctx))
	check(old, false, "expired")
	exec("DELETE FROM tasks WHERE id=$1", a.ID)
	check(one, false, "revoked")
	check(shared, true, "pending")
	var purged int
	must(d.QueryRow("SELECT count(*) FROM auth_session_events WHERE action='purged'").Scan(&purged))
	if purged != 2 {
		t.Fatal(purged)
	}
}

func TestVaultLoginExpiresDuringEnrollment(t *testing.T) {
	d, err := Open(scratchDSN(t, "vault_login_cutoff"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("local", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	owner := mustBreakGlass(t, d).ID
	var cutoff time.Time
	if err := d.QueryRow("SELECT clock_timestamp()").Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	login := EnrollmentLogin{SessionID: uuid.NewString(), ExpiresAt: cutoff}
	if _, err := d.CreateSession(login.SessionID, owner, cutoff.Add(time.Hour), "enrollment", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Only the authenticated principal's earlier deadline has elapsed.
	_, err = EnrollSynthetic(t.Context(), tx, owner, task.ID, "task_only", cutoff.Add(-time.Second), login)
	if !errors.Is(err, ErrEnrollmentLogin) {
		t.Fatal("late enrollment succeeded", err)
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM auth_vault_entries").Scan(&count); err != nil || count != 0 {
		t.Fatal("late enrollment wrote an entry", err)
	}
}
