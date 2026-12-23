package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

func seedSweepPair(t *testing.T, f *vaultFixture) (expired, fresh string) {
	t.Helper()
	insert := func(retain, credential time.Time) string {
		entryID, versionID := uuid.NewString(), uuid.NewString()
		tx, err := f.v.pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`INSERT INTO auth_vault_entries(id,owner_user_id,custody_mode)
 VALUES($1,$2,'reusable')`, entryID, f.actor); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO auth_vault_versions(id,entry_id,version,state,sealed_ref,credential_expires_at,retain_until)
 VALUES($1,$2,1,'pending','enc:v1:sweep',$3,$4)`, versionID, entryID, credential, retain); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return entryID
	}
	now := time.Now().UTC()
	expired = insert(now.Add(-time.Hour), now.Add(time.Hour))
	fresh = insert(now.Add(time.Hour), now.Add(2*time.Hour))
	return expired, fresh
}

func checkSweepPair(t *testing.T, f *vaultFixture, expired, fresh string) {
	t.Helper()
	var expiredState string
	var expiredRevoked, freshRevoked bool
	if err := f.v.pg.QueryRow(`SELECT v.state,v.revoked_at IS NOT NULL FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id WHERE e.id=$1`, expired).Scan(&expiredState, &expiredRevoked); err != nil {
		t.Fatal(err)
	}
	if expiredState != "retention_ended" || !expiredRevoked {
		t.Fatalf("expired record not swept: state=%s revoked=%t", expiredState, expiredRevoked)
	}
	if err := f.v.pg.QueryRow(`SELECT v.revoked_at IS NOT NULL FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id WHERE e.id=$1`, fresh).Scan(&freshRevoked); err != nil {
		t.Fatal(err)
	}
	if freshRevoked {
		t.Fatal("fresh record was swept")
	}
}

func TestVaultSweepRunsInEveryMode(t *testing.T) {
	f := newVaultFixture(t)
	for _, mode := range []string{"off", "locked", "synthetic", "isolated"} {
		t.Run(mode, func(t *testing.T) {
			expired, fresh := seedSweepPair(t, f)
			t.Setenv("ARTEX_AUTH_VAULT", mode)
			t.Setenv("ARTEX_AUTH_VAULT_ADMINS", fmt.Sprint(f.actor))
			if mode == "off" {
				if v, err := openVault(f.v.pg); err != nil || v != nil {
					t.Fatalf("off mode returned a business service: %v %v", v, err)
				}
				m := &vaultMaintenance{pg: f.v.pg}
				m.sweepOnce(context.Background())
				checkSweepPair(t, f, expired, fresh)
				// Idempotent and retryable after a failed attempt.
				before := countEventsForKey(t, f, "sweep")
				m.sweepOnce(context.Background())
				if after := countEventsForKey(t, f, "sweep"); after != before {
					t.Fatalf("repeated sweep repeated audit events: %d -> %d", before, after)
				}
				ctx, cancel := context.WithCancel(context.Background())
				m.start(ctx)
				m.start(ctx)
				if m.loops.Load() != 1 {
					t.Fatalf("duplicate maintenance start loops=%d", m.loops.Load())
				}
				cancel()
				m.wait()
				return
			}
			v, err := openVault(f.v.pg)
			if err != nil || v == nil {
				t.Fatalf("openVault(%s): %v", mode, err)
			}
			if mode == "locked" && v.enabled {
				t.Fatal("locked mode enabled business processing")
			}
			v.maintain(context.Background())
			checkSweepPair(t, f, expired, fresh)
			before := countEventsForKey(t, f, "sweep")
			v.maintain(context.Background())
			if after := countEventsForKey(t, f, "sweep"); after != before {
				t.Fatalf("repeated sweep repeated audit events: %d -> %d", before, after)
			}
		})
	}

	// Failure, cancellation and recovery on the maintenance runner.
	expired, fresh := seedSweepPair(t, f)
	m := &vaultMaintenance{pg: f.v.pg}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	m.sweepOnce(ctx)
	snap := m.cleanup.snapshot()
	if !snap.Degraded || snap.Failures != 1 || snap.FailureReason == "" {
		t.Fatalf("failed sweep not recorded: %+v", snap)
	}
	// Record is still present until a successful retry.
	var revoked bool
	if err := f.v.pg.QueryRow(`SELECT v.revoked_at IS NOT NULL FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id WHERE e.id=$1`, expired).Scan(&revoked); err != nil || revoked {
		t.Fatalf("failed sweep still changed data: %t %v", revoked, err)
	}
	m.sweepOnce(context.Background())
	checkSweepPair(t, f, expired, fresh)
	snap = m.cleanup.snapshot()
	if snap.Degraded || snap.Failures != 1 || snap.LastSuccess.IsZero() {
		t.Fatalf("recovery snapshot mismatch: %+v", snap)
	}
}

func countEventsForKey(t *testing.T, f *vaultFixture, action string) int {
	t.Helper()
	var n int
	if err := f.v.pg.QueryRow("SELECT count(*) FROM auth_session_events WHERE action=$1", action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestVaultOfflineHealthAndAdminVisibility(t *testing.T) {
	f := newVaultFixture(t)
	read := func(user int64) map[string]any {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/auth-vault/status", nil)
		if user != 0 {
			req = withPrincipal(req, Principal{UserID: user, Method: AuthPassword, SessionID: f.login.SessionID, ExpiresAt: f.login.ExpiresAt})
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		if user == 0 {
			if rec.Code != 401 {
				t.Fatalf("anonymous status %d", rec.Code)
			}
			return nil
		}
		var data map[string]any
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(rec.Body.Bytes(), &data) != nil {
			t.Fatalf("status failed: %d", rec.Code)
		}
		return data
	}
	read(0)
	if r := read(f.actor); r["enabled"] != true || r["ready"] != false || r["state"] != "stopped" {
		t.Fatalf("stopped: %v", r)
	}
	v := f.v
	v.running.Store(true)
	v.cleanup.beginLifecycle(1)
	if r := read(f.actor); r["starting"] != true || r["ready"] != false {
		t.Fatalf("startup: %v", r)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if err := v.cleanup.sweepFor(ctx, v.pg, 1); err == nil {
		t.Fatal("expected failed sweep")
	}
	if r := read(f.actor); r["state"] != "degraded" || r["ready"] != false || r["last_cleanup_error"] != "timeout" {
		t.Fatalf("degraded: %v", r)
	}
	if err := v.cleanup.sweepFor(t.Context(), v.pg, 1); err != nil {
		t.Fatal(err)
	}
	r := read(f.actor)
	if r["ready"] != true || r["degraded"] != false || r["last_cleanup_success"] == nil || r["metrics"] == nil {
		t.Fatalf("ready: %v", r)
	}
	var viewer int64
	if err := v.pg.QueryRow("INSERT INTO users(username) VALUES ('read-only-user') RETURNING id").Scan(&viewer); err != nil {
		t.Fatal(err)
	}
	r = read(viewer)
	if r["ready"] != true {
		t.Fatal("missing readiness for viewer")
	}
	for _, key := range []string{"background", "metrics", "cleanup_ready", "last_cleanup_attempt", "last_cleanup_error", "last_cleanup_success"} {
		if _, ok := r[key]; ok {
			t.Fatalf("viewer got %s", key)
		}
	}
	v.cleanup.endLifecycle(1)
	v.running.Store(false)
	if read(f.actor)["ready"] != false {
		t.Fatal("still ready after stopping")
	}
}
