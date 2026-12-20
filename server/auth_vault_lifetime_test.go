package server

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

// The identity used to create a grant must be authenticated by the server;
// task metadata, guessed session IDs and login state from another user cannot
// substitute for it. No login identifier belongs in a vault DTO or event.
func TestVaultLoginEnrollmentRequiresOwner(t *testing.T) {
	f := newVaultFixture(t)
	pg := f.v.pg
	path := fmt.Sprintf("/api/tasks/%d/auth-enrollments", f.a)
	const body = `{"custody_mode":"task_only"}`
	f.send("POST", path, `{"custody_mode":"task_only","session_id":"caller-selected"}`, 0, 422)
	original := f.login
	other, err := pg.CreateUser(db.NewUser{Username: "unrelated"})
	if err != nil {
		t.Fatal(err)
	}
	wrong := uuid.NewString()
	if _, err = pg.CreateSession(wrong, other.ID, original.ExpiresAt, "unrelated", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	for _, login := range []db.EnrollmentLogin{
		{}, {SessionID: wrong, ExpiresAt: original.ExpiresAt},
		{SessionID: original.SessionID, ExpiresAt: time.Now().Add(-time.Hour)},
		{SessionID: uuid.NewString(), ExpiresAt: original.ExpiresAt},
	} {
		f.login = login
		f.send("POST", path, body, 0, 403)
	}
	f.login = original
	id := f.enroll("task_only")
	entry := "/api/auth-vault/entries/" + id
	var ref string
	if err = pg.QueryRow("SELECT vault_lifetime::text FROM user_sessions WHERE id=$1", original.SessionID).Scan(&ref); err != nil || ref == original.SessionID || ref == "" {
		t.Fatal("invalid issuer reference")
	}
	for _, u := range []string{entry, entry + "/events", "/api/auth-vault/entries"} {
		raw := f.send("GET", u, "", 0, 200)
		if bytes.Contains(raw, []byte(original.SessionID)) || bytes.Contains(raw, []byte(ref)) {
			t.Fatal("login identifier in vault report")
		}
	}
	if _, err = pg.RevokeSession(original.SessionID); err != nil {
		t.Fatal(err)
	}
	f.send("POST", path, body, 0, 403)
}

func TestVaultLoginRollbackAndCrossTaskStop(t *testing.T) {
	f := newVaultFixture(t)
	pg := f.v.pg
	id := f.enroll("reusable")
	a := f.bind(id, f.a, 200)
	f.send("POST", a+"/verify", "{}", f.entry(id).Revision, 200)
	f.bind(id, f.b, 200)
	one, two := f.worker(f.a), f.worker(f.b)
	one.read(t, "OK")
	two.read(t, "OK")
	tx, err := pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE user_sessions SET revoked_at=now() WHERE id=$1", f.login.SessionID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRow("SELECT count(*) FROM auth_run_leases WHERE revoked_at IS NULL").Scan(&count); err != nil || count != 0 {
		t.Fatal("logout did not synchronously invalidate leases")
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	one.read(t, "OK")
	two.read(t, "OK")
	if _, err = pg.Exec("DELETE FROM user_sessions WHERE id=$1", f.login.SessionID); err != nil {
		t.Fatal(err)
	}
	one.read(t, "BINDING_REQUIRED")
	two.read(t, "BINDING_REQUIRED")
	if err = pg.QueryRow(`SELECT count(*) FROM auth_vault_versions WHERE entry_id=$1 AND state='revoked' AND sealed_ref IS NULL AND login_ref IS NULL`, id).Scan(&count); err != nil || count != 1 {
		t.Fatal("deleted login left a live version")
	}
}

func TestVaultLoginOnlyShortensDeadlines(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("reusable")
	a := f.bind(id, f.a, 200)
	f.send("POST", a+"/verify", "{}", f.entry(id).Revision, 200)
	w := f.worker(f.a)
	w.read(t, "OK")
	until := time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute)
	for _, next := range []time.Time{until, until.Add(time.Hour)} {
		if _, err := f.v.pg.Exec("UPDATE user_sessions SET expires_at=$1 WHERE id=$2", next, f.login.SessionID); err != nil {
			t.Fatal(err)
		}
		w.read(t, "OK")
		var deadline time.Time
		if err := f.v.pg.QueryRow("SELECT lease_until FROM auth_run_leases WHERE revoked_at IS NULL").Scan(&deadline); err != nil || !deadline.Equal(until) {
			t.Fatal("lease not bounded by earliest login expiry", err)
		}
	}
	if _, err := f.v.pg.Exec("UPDATE user_sessions SET expires_at=now() WHERE id=$1", f.login.SessionID); err != nil {
		t.Fatal(err)
	}
	w.read(t, "BINDING_REQUIRED")
	if got := f.entry(id).State; got != "expired" {
		t.Fatal(got)
	}
}

func TestVaultLoginDeadlineBlocksSuspendResume(t *testing.T) {
	for _, action := range []string{"suspend", "resume"} {
		t.Run(action, func(t *testing.T) {
			f := newVaultFixture(t)
			id := f.enroll("reusable")
			path := "/api/auth-vault/entries/" + id
			if action == "resume" {
				f.send("POST", path+"/suspend", "{}", f.entry(id).Revision, 200)
			}
			// Reproduce natural expiry before the sweeper runs. Changing the
			// issuer's session row would instead trigger immediate revocation.
			if _, err := f.v.pg.Exec(`UPDATE auth_vault_versions SET login_until=clock_timestamp()
				WHERE entry_id=$1`, id); err != nil {
				t.Fatal(err)
			}
			type snapshot struct {
				state                      string
				epoch, revision, successes int64
			}
			read := func() snapshot {
				t.Helper()
				var s snapshot
				err := f.v.pg.QueryRow(`SELECT v.state, v.epoch, e.revision,
					(SELECT count(*) FROM auth_session_events WHERE entry_id=e.id AND action=$2 AND reason='OK')
					FROM auth_vault_entries e JOIN auth_vault_versions v
					ON v.entry_id=e.id AND v.version=e.current_version
					WHERE e.id=$1 AND v.revoked_at IS NULL AND v.retain_until>clock_timestamp()`, id, action).
					Scan(&s.state, &s.epoch, &s.revision, &s.successes)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			before := read()
			f.send("POST", path+"/"+action, "{}", before.revision, 409)
			if after := read(); after != before {
				t.Fatalf("rejected %s changed state: before=%+v after=%+v", action, before, after)
			}
		})
	}
}

func TestVaultLoginConcurrentLogout(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("reusable")
	a := f.bind(id, f.a, 200)
	f.send("POST", a+"/verify", "{}", f.entry(id).Revision, 200)
	f.bind(id, f.b, 200)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var peers []*syntheticWorker
	for i := 0; i < 8; i++ {
		w := f.worker([]int64{f.a, f.b}[i%2])
		peers = append(peers, w)
		wg.Go(func() {
			<-start
			out, err := w.run.ReadSyntheticProfile(w.ctx, w.ri, "qa_reader")
			if err != nil || (out.Reason != "OK" && out.Reason != "BINDING_REQUIRED" && out.Reason != "REVOKED") {
				t.Errorf("unexpected read result %s: %v", out.Reason, err)
			}
		})
	}
	close(start)
	ok, err := f.v.pg.RevokeSession(f.login.SessionID)
	wg.Wait()
	if !ok || err != nil {
		t.Fatal("logout did not commit", err)
	}
	for _, w := range peers {
		w.read(t, "BINDING_REQUIRED")
	}
	var active int
	if err := f.v.pg.QueryRow("SELECT count(*) FROM auth_run_leases WHERE revoked_at IS NULL").Scan(&active); err != nil || active > 0 {
		t.Fatal("live leases after committed logout", err)
	}
}
