package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestVaultCleanupGenerationIgnoresOldCallbacks(t *testing.T) {
	f := newVaultFixture(t)
	oldCleanup := vaultCleanupSweep
	t.Cleanup(func() { vaultCleanupSweep = oldCleanup })
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	vaultCleanupSweep = func(ctx context.Context, pg *db.DB) error {
		once.Do(func() { close(started) })
		<-release
		return pg.SweepVault(ctx)
	}
	var cleanup vaultCleanupState
	cleanup.beginLifecycle(1)
	done := make(chan error, 1)
	go func() { done <- cleanup.sweepFor(context.Background(), f.v.pg, 1) }()
	<-started
	cleanup.beginLifecycle(2)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	snap := cleanup.snapshot()
	if snap.RunSuccess || snap.RunSettled || !snap.LastSuccess.IsZero() {
		t.Fatalf("old generation callback changed new run state: %+v", snap)
	}
	vaultCleanupSweep = func(ctx context.Context, pg *db.DB) error { return pg.SweepVault(ctx) }
	if err := cleanup.sweepFor(context.Background(), f.v.pg, 2); err != nil {
		t.Fatal(err)
	}
	snap = cleanup.snapshot()
	if !snap.RunSuccess || !snap.RunSettled || snap.LastSuccess.IsZero() {
		t.Fatalf("new generation success not recorded: %+v", snap)
	}
}

func TestVaultStartupMaintenanceRunsWithoutManualSweep(t *testing.T) {
	f := newVaultFixture(t)
	// Off mode: the standalone maintenance runner must sweep on its own.
	expired, fresh := seedSweepPair(t, f)
	t.Setenv("ARTEX_AUTH_VAULT", "off")
	ctx, cancel := context.WithCancel(context.Background())
	m := newVaultMaintenance(f.v.pg)
	m.start(ctx)
	m.start(ctx) // idempotent: no duplicate loop
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var revoked bool
		if err := f.v.pg.QueryRow(`SELECT v.revoked_at IS NOT NULL FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id WHERE e.id=$1`, expired).Scan(&revoked); err == nil && revoked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	checkSweepPair(t, f, expired, fresh)
	if m.loops.Load() != 1 {
		t.Fatalf("duplicate maintenance loops: %d", m.loops.Load())
	}
	cancel()
	m.wait()

	// Locked mode: start() runs cleanup only, no business readiness.
	expired2, fresh2 := seedSweepPair(t, f)
	t.Setenv("ARTEX_AUTH_VAULT", "locked")
	v, err := openVault(f.v.pg)
	if err != nil {
		t.Fatal(err)
	}
	if v.enabled {
		t.Fatal("locked mode enabled business processing")
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	v.start(ctx2)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var revoked bool
		if err := f.v.pg.QueryRow(`SELECT v.revoked_at IS NOT NULL FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id WHERE e.id=$1`, expired2).Scan(&revoked); err == nil && revoked {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	checkSweepPair(t, f, expired2, fresh2)
	cancel2()
	v.wait()
	if v.running.Load() {
		t.Fatal("locked service still running after cancel")
	}
}
