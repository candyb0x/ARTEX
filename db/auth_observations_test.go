package db

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestVaultObservationConsentAndIsolation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()
	makeTask := func() int64 {
		v, err := d.CreateTask("offline vault observation", "demo", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	a, b := makeTask(), makeTask()
	defer d.DeleteTask(a)
	defer d.DeleteTask(b)
	set := func(on bool) {
		_, e := d.Exec("UPDATE tasks SET status='running', auth_observe=$1,auth_observe_since=clock_timestamp()-interval '1 minute' WHERE id=$2", on, a)
		if e != nil {
			t.Fatal(e)
		}
	}
	event := uuid.New()
	add := func(at time.Time) {
		if err := d.RecordAuthObservation(ctx, a, event, at, true, true, false); err != nil {
			t.Fatal(err)
		}
	}
	assert := func(id int64, n int) {
		o, e := d.AuthObservations(ctx, id)
		if e != nil || len(o) != n {
			t.Fatalf("got %v, %v want %d", o, e, n)
		}
		if n > 0 && (o[0].AuthKind != "composite" || o[0].Completeness != "partial") {
			t.Fatal("unexpected projection")
		}
	}
	set(false)
	add(time.Now())
	assert(a, 0)
	set(true)
	add(time.Now().Add(-time.Hour))
	assert(a, 0)
	// Make consent older than the retention window to independently test
	// the 24-hour floor, even when all other guards permit observation.
	if _, err := d.Exec("UPDATE tasks SET auth_observe_since=now()-interval '48 hours' WHERE id=$1", a); err != nil {
		t.Fatal(err)
	}
	add(time.Now().Add(-25 * time.Hour))
	var stored int
	if err := d.QueryRow("SELECT count(*) FROM auth_observations WHERE task_id=$1", a).Scan(&stored); err != nil || stored != 0 {
		t.Fatal("old observation accepted", err)
	}
	add(time.Now())
	add(time.Now())
	assert(a, 1)
	assert(b, 0)
	response, auth, old := uuid.New(), uuid.New(), uuid.New()
	if err := d.RecordAuthObservation(ctx, a, response, time.Now(), false, false, true); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordAuthObservation(ctx, a, auth, time.Now(), false, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("INSERT INTO auth_observations(task_id,event_id,auth_kind,observed_at) VALUES($1,$2,'composite',now())", a, old); err != nil {
		t.Fatal(err)
	}
	rows, err := d.AuthObservations(ctx, a)
	if err != nil || len(rows) != 4 {
		t.Fatalf("got %d records, err=%v", len(rows), err)
	}
	for _, r := range rows {
		switch r.EventID {
		case event.String():
			if r.SetsCookie == nil || *r.SetsCookie || r.AuthKind != "composite" {
				t.Fatal("request-only signal lost")
			}
		case response.String():
			if r.SetsCookie == nil || !*r.SetsCookie || r.AuthKind != "response_only" {
				t.Fatal("response promoted")
			}
		case auth.String():
			if r.SetsCookie == nil || !*r.SetsCookie || r.AuthKind != "authorization" {
				t.Fatal("mixed directions merged")
			}
		case old.String():
			if r.SetsCookie != nil || r.AuthKind != "legacy_unknown" {
				t.Fatal("inferred direction for old data")
			}
		default:
			t.Fatal("unexpected event")
		}
	}
	if _, err := d.Exec("UPDATE tasks SET status='done' WHERE id=$1", a); err != nil {
		t.Fatal(err)
	}
	assert(a, 0)
}
