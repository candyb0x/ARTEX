package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/traffic"
	"github.com/google/uuid"
)

func TestVaultModesIndependentOfHistory(t *testing.T) {
	f := newVaultFixture(t)
	pg := f.v.pg
	var count int
	if err := pg.QueryRow("SELECT count(*) FROM auth_vault_installation").Scan(&count); err != nil || count != 0 {
		t.Fatal("enabling synthetic wrote an installation lock", err)
	}
	if _, err := pg.Exec("INSERT INTO auth_vault_installation(singleton) VALUES(true)"); err != nil {
		t.Fatal(err)
	}
	// Simulate the marker left by an older install through several restarts.
	for _, tc := range []struct {
		mode             string
		enabled, protect bool
	}{
		{"synthetic", true, false}, {"locked", false, true}, {"off", false, false}, {"isolated", true, true}, {"", true, false}, {"live", true, false},
	} {
		t.Run("mode_"+tc.mode, func(t *testing.T) {
			t.Setenv("ARTEX_AUTH_VAULT", tc.mode)
			v, err := openVault(pg)
			if err != nil {
				t.Fatal(err)
			}
			if (v != nil && v.enabled) != tc.enabled || v.protectsInstance() != tc.protect {
				t.Fatal("wrong startup mode")
			}
			m := &Manager{pg: pg, vault: v, llmRecOn: true}
			if m.LLMRecordEnabled() == tc.protect {
				t.Fatal("unexpected recorder state")
			}
			s := &Server{m: m}
			mux := newAPIMux()
			for _, url := range []string{"/api/traffic", "/api/traffic/ingest", "/api/traffic/export/har", "/api/traffic/replay", "/api/traffic/rewrite-rules", "/api/browser/status", "/api/tasks/1/credentials", "/api/llm/records", "/api/tasks/1/archive", "/api/task-archives/1/restore"} {
				s.handle(mux, "GET "+url, perm.Authenticated, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
				h := s.requirePerm(mux)
				expected := 204
				if tc.protect {
					expected = 403
				}
				req := httptest.NewRequest("GET", url, nil)
				for _, login := range []bool{false, true} {
					if login {
						req = withPrincipal(req, Principal{UserID: f.actor, Method: AuthPassword})
					}
					w := httptest.NewRecorder()
					h.ServeHTTP(w, req)
					if (!login && w.Code != 401) || (login && w.Code != expected) {
						t.Fatalf("mode %q %s login %v got %d", tc.mode, url, login, w.Code)
					}
				}
			}
			client := &vaultFixture{t: t, actor: f.actor, v: v, h: s.requirePerm(s.apiRoutes())}
			var status struct{ Protected, Enabled bool }
			if err := json.Unmarshal(client.send("GET", "/api/auth-vault/status", "", 0, 200), &status); err != nil || status.Protected != tc.protect || status.Enabled != tc.enabled {
				t.Fatal("wrong protection response", err)
			}
			switch {
			case v == nil:
				client.send("GET", vaultHistory, "", 0, 404)
			case !tc.enabled:
				client.send("GET", vaultHistory, "", 0, 403)
			default:
				client.send("GET", vaultHistory, "", 0, 200)
			}
			if tc.mode == "synthetic" {
				client.send("GET", "/api/traffic", "", 0, 200)
				client.send("PUT", fmt.Sprintf("/api/tasks/%d/auth-observations", f.a), `{"enabled":true}`, 0, 409)
				ctx := t.Context()
				if m.withVault(ctx, fmt.Sprint(f.a), "") != ctx || m.withVault(ctx, "", "") != ctx {
					t.Fatal("unrelated run enrolled in simulator")
				}
			}
		})
	}
}

func TestVaultRecorderBeforeObserver(t *testing.T) {
	for _, mode := range []string{"live", "live_strict"} {
		t.Run(mode, func(t *testing.T) {
			open, dir := selectTrafficStore(&vaultService{enabled: true, live: true, strict: mode == "live_strict"})
			store, err := open(t.TempDir()+"/"+dir, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			// The store itself must apply the policy, even before any observers exist.
			err = store.RecordExternal(traffic.ExternalExchange{
				Method: "GET", URL: "https://example.invalid/path-marker?q=query-marker", Status: 200,
				RequestHeaders: map[string]string{"X-Inert": "header-marker"}, ResponseBody: "body-marker",
			})
			if mode == "live_strict" {
				if !errors.Is(err, traffic.ErrProtectedMode) {
					t.Fatal("strict store did not reject the record", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rows, err := store.Search("", 0, 10)
			if err != nil || len(rows) != 1 {
				t.Fatal(len(rows), err)
			}
			req, resp, err := store.Get(rows[0].ID)
			if err != nil || !strings.Contains(rows[0].URL+req+resp, "body-marker") {
				t.Fatal("ordinary live mode should keep full traffic monitoring alongside parallel auth capture", err)
			}
		})
	}
}

func TestVaultEntryScopeProjection(t *testing.T) {
	f := newVaultFixture(t)
	id := f.enroll("reusable")
	base := "/api/auth-vault/entries"
	check := func(task int64, want, reason string) {
		t.Helper()
		query := ""
		if task > 0 {
			query = fmt.Sprintf("?task_id=%d", task)
		}
		type projection struct {
			Can    json.RawMessage `json:"can_bind"`
			Reason string          `json:"reason"`
		}
		var detail projection
		var list struct {
			Entries []projection `json:"entries"`
		}
		if err := json.Unmarshal(f.send("GET", base+"/"+id+query, "", 0, 200), &detail); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(f.send("GET", base+query, "", 0, 200), &list); err != nil || len(list.Entries) != 1 {
			t.Fatal("bad list", err)
		}
		for _, p := range []projection{detail, list.Entries[0]} {
			if string(p.Can) != want || p.Reason != reason {
				t.Fatalf("task %d got %s %s, want %s %s", task, p.Can, p.Reason, want, reason)
			}
		}
	}
	check(0, "null", "TASK_REQUIRED")
	check(f.a, "true", "OK")
	f.bind(id, f.a, 200)
	check(f.a, "false", "ALREADY_BOUND")
	check(f.b, "true", "OK")
	check(0, "null", "TASK_REQUIRED")
	f.send("GET", base+"/"+id+"?task_id=0", "", 0, 422)
	f.send("GET", base+"/"+id+"?task_id=1&task_id=2", "", 0, 422)
}

func TestVaultFixedDecisionTime(t *testing.T) {
	f := newVaultFixture(t)
	ctx := t.Context()
	tx, err := f.v.pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	start := time.Date(2037, 1, 2, 3, 4, 5, 0, time.UTC)
	login := db.EnrollmentLogin{SessionID: uuid.NewString(), ExpiresAt: start.Add(24 * time.Hour)}
	if _, err := f.v.pg.CreateSession(login.SessionID, f.actor, login.ExpiresAt, "fixed-time fixture", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	id, err := db.EnrollSynthetic(ctx, tx, f.actor, f.a, "reusable", start, login)
	if err != nil {
		t.Fatal(err)
	}
	end := start.Add(8 * time.Hour)
	if _, err = tx.Exec(`INSERT INTO task_auth_sessions(id,task_id,entry_id,material_version,session_key,granted_by,binding_until)
 VALUES($1,$2,$3,1,'test_time',$4,$5)`, uuid.NewString(), f.a, id, f.actor, end); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{{start.Add(-time.Nanosecond), false}, {start, true}, {end.Add(-time.Nanosecond), true}, {end, false}} {
		e, err := db.VaultEntry(ctx, tx, id, f.actor, false, tc.at)
		if err != nil {
			t.Fatal(err)
		}
		all, err := db.VaultEntries(ctx, tx, f.actor, tc.at, nil)
		if err != nil || len(all) != 1 {
			t.Fatal(err)
		}
		b, err := db.LockVaultBinding(ctx, tx, f.a, "", "test_time", tc.at)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := db.VaultBindings(ctx, tx, f.a, tc.at)
		if err != nil || len(bound) != 1 {
			t.Fatal(err)
		}
		for _, ok := range []bool{e.Proof.Active(tc.at), all[0].Proof.Active(tc.at), b.Proof.Active(tc.at), bound[0].Proof.Active(tc.at)} {
			if ok != tc.want {
				t.Fatalf("%s: got %t want %t", tc.at, ok, tc.want)
			}
		}
	}
}
