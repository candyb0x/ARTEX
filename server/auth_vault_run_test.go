package server

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
	"github.com/google/uuid"
)

type syntheticWorker struct {
	run *vaultRun
	ctx context.Context
	ri  agent.RunInfo
}

func (f *vaultFixture) worker(id int64) *syntheticWorker {
	f.t.Helper()
	ri := agent.RunInfo{TaskID: id, RunID: uuid.NewString()}
	err := f.v.pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,state,unclaim_token)
 SELECT exploration_id,'intent','running','fixture-claim' FROM tasks WHERE id=$1 RETURNING id,exploration_id`, id).Scan(&ri.IntentID, &ri.ExplorationID)
	if err != nil {
		f.t.Fatal(err)
	}
	ctx := agent.WithRunInfo(f.t.Context(), ri)
	scope, err := f.v.scope(ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	scope.claim = "fixture-claim"
	return &syntheticWorker{scope, ctx, ri}
}
func (w *syntheticWorker) read(t *testing.T, expected string) {
	t.Helper()
	res, err := w.run.ReadSyntheticProfile(w.ctx, w.ri, "qa_reader")
	if err != nil || res.Reason != expected || res.Allowed != (expected == "OK") {
		t.Fatalf("expected %s, got %+v, %v", expected, res, err)
	}
}

func TestVaultOfflineAgentReuse(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("reusable")
	first := f.bind(id, f.a, 200)
	f.send("POST", first+"/verify", "{}", f.entry(id).Revision, 200)
	second := f.bind(id, f.b, 200)
	a, b, c := f.worker(f.a), f.worker(f.b), f.worker(f.c)
	a.read(t, "OK")
	b.read(t, "OK")
	c.read(t, "BINDING_REQUIRED")
	var n int
	count := func(q string, want int) {
		t.Helper()
		if err := f.v.pg.QueryRow(q).Scan(&n); err != nil || n != want {
			t.Fatalf("%s got %d, want %d: %v", q, n, want, err)
		}
	}
	count("SELECT count(*) FROM auth_vault_versions", 1)
	count("SELECT count(*) FROM auth_session_events WHERE action='verify'", 1)
	count("SELECT count(*) FROM auth_run_leases WHERE revoked_at IS NULL", 2)
	rows, err := b.run.ListAuthSessions(b.ctx, f.b)
	if err != nil || len(rows) != 1 || !rows[0].Usable {
		t.Fatal("expected one usable identity", err)
	}
	if _, err := b.run.ListAuthSessions(b.ctx, f.a); err == nil {
		t.Fatal("cross-task list")
	}
	if err := a.run.EndAuthRun(a.ctx, a.ri); err != nil {
		t.Fatal(err)
	}
	a.read(t, "RUN_ENDED")
	count("SELECT count(*) FROM auth_run_leases WHERE revoked_at IS NULL", 1)
	if _, err := f.v.pg.Exec("UPDATE tasks SET paused=true WHERE id=$1", f.a); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.pg.Exec("UPDATE tasks SET paused=false WHERE id=$1", f.a); err != nil {
		t.Fatal(err)
	}
	a.read(t, "RUN_ENDED")
	b.read(t, "OK")
	f.send("DELETE", second, "", f.entry(id).Revision, 200)
	b.read(t, "BINDING_REQUIRED")
	f.bind(id, f.b, 200)
	b.read(t, "VERSION_CHANGED")
	newer := f.worker(f.b)
	newer.read(t, "OK")
	if _, err := f.v.pg.Exec("UPDATE auth_vault_versions SET verification_due_at=now(), verified_at=now()-interval '5 minutes' WHERE entry_id=$1", id); err != nil {
		t.Fatal(err)
	}
	newer.read(t, "VERIFICATION_REQUIRED")
}

func TestVaultConcurrentRevocation(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("reusable")
	a := f.bind(id, f.a, 200)
	f.bind(id, f.b, 200)
	f.send("POST", a+"/verify", "{}", f.entry(id).Revision, 200)
	var wg sync.WaitGroup
	var runs []*syntheticWorker
	for i := 0; i < 6; i++ {
		runs = append(runs, f.worker([]int64{f.a, f.b}[i%2]))
	}
	goNow := make(chan struct{})
	for _, r := range runs {
		wg.Go(func() {
			<-goNow
			out, err := r.run.ReadSyntheticProfile(r.ctx, r.ri, "qa_reader")
			if err != nil || (out.Reason != "OK" && out.Reason != "BINDING_REQUIRED" && out.Reason != "REVOKED") {
				t.Errorf("%+v %v", out, err)
			}
		})
	}
	close(goNow)
	f.send("DELETE", "/api/auth-vault/entries/"+id, "", f.entry(id).Revision, 200)
	wg.Wait()
	for _, r := range runs {
		r.read(t, "BINDING_REQUIRED")
	}
	var live int
	if err := f.v.pg.QueryRow("SELECT count(*) FROM auth_run_leases WHERE revoked_at IS NULL").Scan(&live); err != nil || live != 0 {
		t.Fatalf("%d live after revoke %v", live, err)
	}
}

// Observation consent starts and ends on the database clock. Keep the test
// event inside that interval without assuming synchronized wall clocks.
func (f *vaultFixture) observationTime() time.Time {
	f.t.Helper()
	var at time.Time
	if err := f.v.pg.QueryRow("SELECT clock_timestamp()").Scan(&at); err != nil {
		f.t.Fatal(err)
	}
	return at
}

func TestVaultObservationAPI(t *testing.T) {
	f := newVaultFixtureMode(t, "isolated")
	path := fmt.Sprintf("/api/tasks/%d/auth-observations", f.a)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.v.run(ctx) }()
	defer func() { cancel(); <-done }()
	f.send("PUT", path, `{"enabled":true}`, 0, 200)
	f.v.observe(traffic.ProtectedObservation{TaskID: fmt.Sprint(f.a), EventID: uuid.NewString(), ObservedAt: f.observationTime(), HasAuthorization: true})
	for end := time.Now().Add(time.Second); ; {
		if strings.Contains(string(f.send("GET", path, "", 0, 200)), "authorization") {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no observation")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(string(f.send("GET", taskVaultPath(f.a), "", 0, 200)), "qa_reader") {
		t.Fatal("observation became usable")
	}
	// Repeating enable must preserve the existing window. Disable must
	// remove persisted data, even if another task is still observing.
	f.send("PUT", path, `{"enabled":true}`, 0, 200)
	if !strings.Contains(string(f.send("GET", path, "", 0, 200)), "authorization") {
		t.Fatal("repeated enable reset the observation window")
	}
	peer := fmt.Sprintf("/api/tasks/%d/auth-observations", f.b)
	f.send("PUT", peer, `{"enabled":true}`, 0, 200)
	at := f.observationTime()
	if err := f.v.pg.RecordAuthObservation(ctx, f.b, uuid.New(), at, true, false, false); err != nil {
		t.Fatal(err)
	}
	f.send("PUT", path, `{"enabled":false}`, 0, 200)
	var count int
	if err := f.v.pg.QueryRow("SELECT count(*) FROM auth_observations WHERE task_id=$1", f.a).Scan(&count); err != nil || count != 0 {
		t.Fatal("disabled task retained observations", err)
	}
	f.send("PUT", path, `{"enabled":true}`, 0, 200)
	if err := f.v.pg.RecordAuthObservation(ctx, f.a, uuid.New(), at, false, true, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(f.send("GET", path, "", 0, 200)), "authorization") ||
		!strings.Contains(string(f.send("GET", peer, "", 0, 200)), "cookie") {
		t.Fatal("observation crossed a task or consent boundary")
	}
}
