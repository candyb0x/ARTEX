package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
	"github.com/google/uuid"
)

// Only responses bound to a specific offline operation have authority.
func TestVaultRuntimeOutcomes(t *testing.T) {
	f := newVaultFixture(t)
	var tp, tn, fp, fn int
	for _, tc := range []struct{ scenario, state string }{
		{"unauthorized", "stale"}, {"signed_out", "stale"}, {"login_redirect", "stale"},
		{"forbidden", "verified"}, {"proxy_failure", "verified"}, {"throttled", "verified"},
		{"server_error", "verified"}, {"timeout", "verified"},
		{"cookie_removed", "invalid"}, {"wrong_identity", "invalid"}, {"issuer_revoke", "revoked"},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			task := f.a
			// Isolate each simulated operation and its verification budget.
			a, err := f.v.pg.CreateTask("offline outcome", "no network", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.v.pg.Exec("UPDATE tasks SET status='running',paused=false,queued=false WHERE id=$1", a.ID); err != nil {
				t.Fatal(err)
			}
			f := *f
			f.t = t
			f.a = a.ID
			id := f.enroll("reusable")
			path := f.bind(id, f.a, 200)
			f.send("POST", path+"/verify", "{}", f.entry(id).Revision, 200)
			f.bind(id, task, 200)
			owner, peer := f.worker(f.a), f.worker(task)
			owner.read(t, "OK")
			peer.read(t, "OK")
			revision := f.entry(id).Revision
			body := fmt.Sprintf(`{"scenario":"%s"}`, tc.scenario)
			receipt := f.send("POST", path+"/simulate", body, revision, 200)
			var r struct {
				State     string
				Synthetic bool
				Sent      *bool
			}
			if err := json.Unmarshal(receipt, &r); err != nil || !r.Synthetic || r.Sent == nil || *r.Sent {
				t.Fatal("bad local result")
			}
			actual := f.entry(id).State
			if actual == "verified" {
				if tc.state == "verified" {
					tn++
				} else {
					fn++
				}
			} else if tc.state == "verified" {
				fp++
			} else {
				tp++
			}
			if actual != tc.state || r.State != tc.state {
				t.Fatalf("state=%s receipt=%s want %s", actual, r.State, tc.state)
			}
			var leases int
			if err := f.v.pg.QueryRow(`SELECT count(*) FROM auth_run_leases l JOIN task_auth_sessions b ON b.id=l.binding_id WHERE b.entry_id=$1 AND l.revoked_at IS NULL`, id).Scan(&leases); err != nil {
				t.Fatal(err)
			}
			switch tc.state {
			case "verified":
				if leases != 2 || f.entry(id).Revision != revision {
					t.Fatal("unrelated error changed the grants")
				}
				peer.read(t, "OK")
			case "stale":
				if leases != 0 {
					t.Fatal("stale lease retained")
				}
				peer.read(t, "VERIFICATION_REQUIRED")
				owner.read(t, "VERIFICATION_REQUIRED")
				f.send("POST", path+"/simulate", body, revision, 412)
			default:
				if leases != 0 {
					t.Fatal("terminal lease retained")
				}
				peer.read(t, "BINDING_REQUIRED")
				owner.read(t, "BINDING_REQUIRED")
			}
			// Release the alias for the next case, including after a soft pause.
			if tc.state == "verified" || tc.state == "stale" {
				f.send("DELETE", "/api/auth-vault/entries/"+id, "", f.entry(id).Revision, 200)
			}
		})
	}
	t.Logf("AV_METRIC runtime-stop n=%d TP=%d TN=%d FP=%d FN=%d", tp+tn+fp+fn, tp, tn, fp, fn)
}

func TestVaultVerifyNeedsCurrentAuthority(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("task_only")
	path := f.bind(id, f.a, 200)
	// The encrypted envelope itself stays untouched. Revocation at the
	// independent test issuer must be enough to refuse manual verification.
	if _, err := f.v.pg.Exec("UPDATE auth_synthetic_sessions SET revoked_at=now()"); err != nil {
		t.Fatal(err)
	}
	f.send("POST", path+"/verify", "{}", f.entry(id).Revision, 409)
	if e := f.entry(id); e.State == "verified" {
		t.Fatal("unavailable session verified")
	}
	f.worker(f.a).read(t, "MATERIAL_UNAVAILABLE")
	var n int
	if err := f.v.pg.QueryRow("SELECT count(*) FROM auth_run_leases").Scan(&n); err != nil || n != 0 {
		t.Fatal("unexpected lease", n, err)
	}
}

func TestVaultAuthorityEndDuringUse(t *testing.T) {
	for _, tc := range []struct{ change, state string }{
		{"revoked_at=now()", "revoked"}, {"authenticated=false", "invalid"}, {"expires_at=now()-interval '1 second'", "expired"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			f := newVaultFixture(t)
			id := f.enroll("reusable")
			path := f.bind(id, f.a, 200)
			f.send("POST", path+"/verify", "{}", f.entry(id).Revision, 200)
			f.bind(id, f.b, 200)
			w, other := f.worker(f.a), f.worker(f.b)
			w.read(t, "OK")
			other.read(t, "OK")
			if _, err := f.v.pg.Exec(`UPDATE auth_synthetic_sessions SET ` + tc.change); err != nil {
				t.Fatal(err)
			}
			w.read(t, "REVOKED")
			other.read(t, "BINDING_REQUIRED")
			if got := f.entry(id).State; got != tc.state {
				t.Fatalf("state=%s", got)
			}
			var left int
			if err := f.v.pg.QueryRow("SELECT count(*) FROM auth_synthetic_sessions").Scan(&left); err != nil || left != 0 {
				t.Fatalf("issuer state not cleared: %v, %d", err, left)
			}
		})
	}
}

func TestVaultUnboundSignalsHaveNoAuthority(t *testing.T) {
	f := newVaultFixtureMode(t, "isolated")
	id := f.enroll("reusable")
	path := f.bind(id, f.a, 200)
	f.send("POST", path+"/verify", "{}", f.entry(id).Revision, 200)
	w := f.worker(f.a)
	rev := f.entry(id).Revision
	f.send("POST", path+"/simulate", `{"scenario":"force_success"}`, rev, 422)
	f.send("POST", path+"/simulate", `{"scenario":"unauthorized","token":"unused"}`, rev, 422)
	f.send("POST", path+"/simulate", `{"scenario":"unauthorized"}`, rev-1, 412)
	if _, err := f.v.pg.Exec("UPDATE tasks SET auth_observe=true,auth_observe_since=now()-interval '1 minute' WHERE id=$1", f.a); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.v.run(ctx) }()
	defer func() { cancel(); <-done }()
	observedAt := f.observationTime()
	for range 3 {
		f.v.observe(traffic.ProtectedObservation{TaskID: fmt.Sprint(f.a), EventID: uuid.NewString(), ObservedAt: observedAt, Status: 401, HasAuthorization: true})
	}
	for end := time.Now().Add(2 * time.Second); ; {
		rows, err := f.v.pg.AuthObservations(t.Context(), f.a)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 3 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("observations missing")
		}
		time.Sleep(time.Millisecond * 10)
	}
	w.read(t, "OK")
	if got := f.entry(id); got.Revision != rev || got.State != "verified" {
		t.Fatal("unbound events changed the account")
	}
}
