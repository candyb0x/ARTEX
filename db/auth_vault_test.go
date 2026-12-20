package db

import (
	"context"
	"crypto/rand"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
)

func TestVaultOfflineEvidenceUpgrade(t *testing.T) {
	dsn := scratchDSN(t, "offline_upgrade")
	files, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	previous := fstest.MapFS{}
	for _, f := range files {
		if f.version <= 38 {
			previous[f.name] = &fstest.MapFile{Data: []byte(f.sql)}
		}
	}
	d, err := openWithMigrations(dsn, previous)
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
