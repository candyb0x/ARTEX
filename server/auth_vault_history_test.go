package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

const vaultHistory = "/api/auth-vault/entries?view=ended"

func TestVaultBindDeadlineDuringWrite(t *testing.T) {
	f := newVaultFixture(t)
	ctx := t.Context()
	tx, err := f.v.pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	task, err := loadVaultTask(ctx, tx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	// Use the database clock for both the marker's not-before time and
	// the start of this request. The write must still check the deadline.
	var start time.Time
	if err := tx.QueryRow("SELECT clock_timestamp()").Scan(&start); err != nil {
		t.Fatal(err)
	}
	id, err := db.EnrollSynthetic(ctx, tx, f.actor, f.a, "reusable", start, f.login)
	if err != nil {
		t.Fatal(err)
	}
	var end time.Time
	if err := tx.QueryRow("SELECT clock_timestamp()").Scan(&end); err != nil {
		t.Fatal(err)
	}
	if !end.After(start) {
		t.Fatal("binding deadline must be in the future at request start")
	}
	call := vaultCall{ctx: ctx, tx: tx, task: task, user: f.actor, now: start, revision: 1}
	call.body, err = json.Marshal(vaultBindRequest{ID: id, Version: 1, Policy: 1, Key: "expired", Until: end,
		Operations: []string{"read_profile"}, Tools: []string{"managed_read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := call.bind(); err != conflictVault {
		t.Fatalf("got %v, want conflict at write time", err)
	}
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM task_auth_sessions").Scan(&n); err != nil || n != 0 {
		t.Fatal("binding created after its deadline", err)
	}
}

func TestVaultOwnerHistory(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("reusable")
	a := f.bind(id, f.a, 200)
	f.bind(id, f.b, 200)
	path := "/api/auth-vault/entries/" + id
	check := func(url string, want int) {
		t.Helper()
		raw := f.send("GET", url, "", 0, 200)
		var entry vaultEntryView
		if err := json.Unmarshal(raw, &entry); err != nil || entry.ID != id || entry.LinkedTasks != want || entry.CreatedAt.IsZero() {
			t.Fatalf("expected %d linked tasks, got %d (%v)", want, entry.LinkedTasks, err)
		}
	}
	check(path, 2)
	f.send("DELETE", a, "", f.entry(id).Revision, 200)
	check(path, 1)
	if _, err := f.v.pg.Exec("UPDATE task_auth_sessions SET binding_until=now() WHERE task_id=$1", f.b); err != nil {
		t.Fatal(err)
	}
	check(path, 0)
	key := uuid.NewString()
	rev := f.entry(id).Revision
	f.send("DELETE", path, "", rev, 200, key)
	f.send("DELETE", path, "", rev, 200, key)
	f.send("DELETE", path, "", f.entry(id).Revision, 409)
	if bytes.Contains(f.send("GET", "/api/auth-vault/entries", "", 0, 200), []byte(id)) {
		t.Fatal("closed entry in the default list")
	}
	raw := f.send("GET", vaultHistory, "", 0, 200)
	var history struct {
		Entries   []vaultEntryView
		Synthetic bool
	}
	if err := json.Unmarshal(raw, &history); err != nil || !history.Synthetic || len(history.Entries) != 1 {
		t.Fatal("expected one ended simulation", err)
	}
	e := history.Entries[0]
	if e.ID != id || e.CanBind != nil || e.LinkedTasks != 0 || e.EndedAt == nil || e.State != "revoked" {
		t.Fatal("bad terminal projection")
	}
	audit := f.send("GET", path+"/events", "", 0, 200)
	if bytes.Count(audit, []byte(`"action":"revoke"`)) != 1 {
		t.Fatal("incorrect audit of repeated revocation")
	}
	for _, field := range []string{f.login.SessionID, "login_ref", "session_digest", "qa_reader", "session_key", "actor_id", "owner_user_id", "task_id"} {
		if bytes.Contains(raw, []byte(field)) || bytes.Contains(audit, []byte(field)) {
			t.Fatalf("unexpected private metadata in owner report")
		}
	}
	f.send("GET", vaultHistory+"&task_id="+fmt.Sprint(f.a), "", 0, 422)
	f.send("GET", vaultHistory+"&view=ended", "", 0, 422)
	f.send("GET", vaultHistory+"&after=malformed", "", 0, 422)
	f.send("GET", "/api/auth-vault/entries?view=unknown", "", 0, 422)
	var other int64
	if err := f.v.pg.QueryRow("INSERT INTO users(username) VALUES ('other-owner') RETURNING id").Scan(&other); err != nil {
		t.Fatal(err)
	}
	owner := f.actor
	f.actor = other
	f.v.admins[other] = true
	if bytes.Contains(f.send("GET", vaultHistory, "", 0, 200), []byte(id)) {
		t.Fatal("history crossed owners")
	}
	f.send("GET", path+"/events", "", 0, 404)
	f.actor = owner
	if _, err := f.v.pg.Exec("UPDATE auth_session_events SET occurred_at=now()-interval '30 days' WHERE entry_id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.pg.Exec("UPDATE auth_vault_versions SET revoked_at=now()-interval '30 days' WHERE entry_id=$1", id); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(f.send("GET", vaultHistory, "", 0, 200), []byte(id)) ||
		!bytes.Contains(f.send("GET", path+"/events", "", 0, 200), []byte(`"events":[]`)) {
		t.Fatal("audit window depends on maintenance")
	}
}

func TestVaultHistoryPagination(t *testing.T) {
	f := newVaultFixture(t)
	// One transaction, tied timestamps. The cursor must still visit each ID once.
	_, err := f.v.pg.Exec(`WITH added AS (
 INSERT INTO auth_vault_entries(id,owner_user_id,custody_mode)
 SELECT gen_random_uuid(),$1,'reusable' FROM generate_series(1,101) RETURNING id
 ) INSERT INTO auth_vault_versions(id,entry_id,version,state,credential_expires_at,retain_until,revoked_at)
 SELECT gen_random_uuid(),id,1,'expired',now(),now(),now() FROM added`, f.actor)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	url := vaultHistory
	for i, n := range []int{100, 1} {
		var page struct {
			Entries []vaultEntryView
			Next    string
		}
		if err := json.Unmarshal(f.send("GET", url, "", 0, 200), &page); err != nil || len(page.Entries) != n || (page.Next != "") != (i == 0) {
			t.Fatalf("bad history page %d: %v", i, err)
		}
		for _, e := range page.Entries {
			if seen[e.ID] || !vaultUUID(e.ID) {
				t.Fatal("duplicate or missing history id")
			}
			seen[e.ID] = true
		}
		url = vaultHistory + "&after=" + page.Next
	}
}

func TestVaultSweepWithoutWorker(t *testing.T) {
	for _, tc := range []struct{ state, reason, change string }{
		{"expired", "LOGIN_EXPIRED", "UPDATE auth_vault_versions SET login_until=now()"},
		{"expired", "LIFETIME_ENDED", "UPDATE auth_synthetic_sessions SET expires_at=now()"},
		{"invalid", "INVALID_EVIDENCE", "UPDATE auth_synthetic_sessions SET authenticated=false"},
		{"revoked", "ISSUER_REVOKED", "UPDATE auth_synthetic_sessions SET revoked_at=now()"},
		{"retention_ended", "RETENTION_ENDED", "UPDATE auth_vault_versions SET retain_until=now()"},
		{"stale", "EVIDENCE_STALE", "UPDATE auth_vault_versions SET verification_due_at=now(),verified_at=now()-interval '5 minutes'"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			f := newVaultFixture(t)
			id := f.enroll("reusable")
			a := f.bind(id, f.a, 200)
			f.send("POST", a+"/verify", "{}", f.entry(id).Revision, 200)
			f.bind(id, f.b, 200)
			f.worker(f.a).read(t, "OK")
			f.worker(f.b).read(t, "OK")
			if _, err := f.v.pg.Exec(tc.change); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := f.v.pg.SweepVault(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			var state string
			var retained bool
			var receipts, leases, bindings, issuers int
			err := f.v.pg.QueryRow(`SELECT state,sealed_ref IS NOT NULL,
 (SELECT count(*) FROM auth_session_events WHERE action='sweep' AND reason=$2),
 (SELECT count(*) FROM auth_run_leases WHERE revoked_at IS NULL),
 (SELECT count(*) FROM task_auth_sessions WHERE revoked_at IS NULL),
 (SELECT count(*) FROM auth_synthetic_sessions)
 FROM auth_vault_versions WHERE entry_id=$1`, id, tc.reason).Scan(&state, &retained, &receipts, &leases, &bindings, &issuers)
			if err != nil || state != tc.state || receipts != 1 || leases != 0 {
				t.Fatalf("state %s receipts %d leases %d: %v", state, receipts, leases, err)
			}
			if tc.state == "stale" {
				if !retained || bindings != 2 || issuers != 1 {
					t.Fatal("stale identity purged")
				}
			} else if retained || bindings != 0 || issuers != 0 {
				t.Fatal("terminal identity not fully purged")
			}
		})
	}
}

func TestVaultLoginTerminationAudit(t *testing.T) {
	f := newVaultFixture(t)
	for _, reason := range []string{"LOGIN_REVOKED", "LOGIN_DELETED", "LOGIN_EXPIRED"} {
		f.login.SessionID = uuid.NewString()
		if _, err := f.v.pg.CreateSession(f.login.SessionID, f.actor, f.login.ExpiresAt, "test", "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		id := f.enroll("reusable")
		events := "/api/auth-vault/entries/" + id + "/events"
		sql := map[string]string{
			"LOGIN_REVOKED": "UPDATE user_sessions SET revoked_at=now() WHERE id=$1",
			"LOGIN_DELETED": "DELETE FROM user_sessions WHERE id=$1",
			"LOGIN_EXPIRED": "UPDATE user_sessions SET expires_at=now() WHERE id=$1",
		}[reason]
		tx, err := f.v.pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(sql, f.login.SessionID); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(f.send("GET", events, "", 0, 200)), reason) {
			t.Fatal("rolled-back receipt persisted")
		}
		if _, err := f.v.pg.Exec(sql, f.login.SessionID); err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(f.send("GET", events, "", 0, 200)), reason) != 1 {
			t.Fatalf("missing cause %s", reason)
		}
	}
}
