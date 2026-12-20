package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type vaultFixture struct {
	t       *testing.T
	actor   int64
	login   db.EnrollmentLogin
	v       *vaultService
	h       http.Handler
	a, b, c int64
}

func newVaultFixture(t *testing.T) *vaultFixture {
	return newVaultFixtureMode(t, "synthetic")
}
func newVaultFixtureMode(t *testing.T, mode string) *vaultFixture {
	t.Helper()
	// Never switch a developer's normal DB into protected mode.
	dsn := strings.TrimSpace(getTestVaultDSN(t))
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("invalid postgres DSN")
	}
	name := "offline_vault_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	u.Path = "/" + name
	pg, err := db.Open(u.String())
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() {
		pg.Close()
		u.Path = "/postgres"
		conn, err := sql.Open("pgx", u.String())
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if _, err := conn.Exec("DROP DATABASE " + pgx.Identifier{name}.Sanitize()); err != nil {
			t.Error(err)
		}
	})
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	var actor int64
	if err := pg.QueryRow("SELECT id FROM users WHERE username='ARTEX'").Scan(&actor); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_AUTH_VAULT", mode)
	t.Setenv("ARTEX_AUTH_VAULT_ADMINS", strconv.FormatInt(actor, 10))
	v, err := openVault(pg)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, vault: v}}
	task := func() int64 {
		x, err := pg.CreateTask("vault synthetic", "no target", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec("UPDATE tasks SET status='running',paused=false,queued=false WHERE id=$1", x.ID); err != nil {
			t.Fatal(err)
		}
		return x.ID
	}
	login := db.EnrollmentLogin{SessionID: uuid.NewString(), ExpiresAt: time.Now().Add(24 * time.Hour)}
	if _, err := pg.CreateSession(login.SessionID, actor, login.ExpiresAt, "test operator", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	return &vaultFixture{t: t, actor: actor, login: login, v: v, h: s.requirePerm(s.apiRoutes()), a: task(), b: task(), c: task()}
}
func getTestVaultDSN(t *testing.T) string {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	return dsn
}
func taskVaultPath(id int64) string { return fmt.Sprintf("/api/tasks/%d/auth-sessions", id) }
func (f *vaultFixture) send(method, path, body string, rev int64, want int, key ...string) []byte {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = withPrincipal(req, Principal{UserID: f.actor, Method: AuthPassword, SessionID: f.login.SessionID, ExpiresAt: f.login.ExpiresAt})
	req.Header.Set("Content-Type", "application/json")
	if len(key) > 0 {
		req.Header.Set("Idempotency-Key", key[0])
	} else {
		req.Header.Set("Idempotency-Key", uuid.NewString())
	}
	req.Header.Set("If-Match", strconv.FormatInt(rev, 10))
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != want {
		f.t.Fatalf("%s %s expected %d, got %d %s", method, path, want, rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sealed_ref") || strings.Contains(rec.Body.String(), "enc:v1:") {
		f.t.Fatal("secret reference in HTTP response")
	}
	return rec.Body.Bytes()
}

type testVaultEntry struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	Retain   string `json:"retain_until"`
	State    string `json:"state"`
}

func (f *vaultFixture) entry(id string) testVaultEntry {
	f.t.Helper()
	var e testVaultEntry
	err := json.Unmarshal(f.send("GET", "/api/auth-vault/entries/"+id, "", 0, 200), &e)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}
func (f *vaultFixture) enroll(mode string) string {
	f.t.Helper()
	path := fmt.Sprintf("/api/tasks/%d/auth-enrollments", f.a)
	key := uuid.NewString()
	body := fmt.Sprintf(`{"custody_mode":"%s"}`, mode)
	var resp struct {
		ID string `json:"entry_id"`
	}
	raw := f.send("POST", path, body, 0, 200, key)
	if json.Unmarshal(raw, &resp) != nil || !vaultUUID(resp.ID) {
		f.t.Fatal("bad entry")
	}
	f.send("POST", path, body, 0, 200, key)
	f.send("POST", path, "{}", 0, 409, key)
	return resp.ID
}
func (f *vaultFixture) bind(id string, task int64, want int) string {
	f.t.Helper()
	e := f.entry(id)
	body := fmt.Sprintf(`{"entry_id":"%s","session_key":"qa_reader","policy_revision":1,"material_version":1,"allowed_operations":["read_profile"],"allowed_tools":["managed_read"],"binding_until":"%s"}`, id, e.Retain)
	var out struct {
		ID string `json:"binding_id"`
	}
	raw := f.send("POST", taskVaultPath(task), body, e.Revision, want)
	if want == 200 && (json.Unmarshal(raw, &out) != nil || !vaultUUID(out.ID)) {
		f.t.Fatal("bad binding")
	}
	return taskVaultPath(task) + "/" + out.ID
}

func TestVaultAuthenticatedMiddleware(t *testing.T) {
	f := newVaultFixture(t)
	s := &Server{m: &Manager{pg: f.v.pg, vault: f.v}, jwtKey: []byte(uuid.NewString())}
	user, err := f.v.pg.GetUserByID(f.actor)
	if err != nil || user == nil {
		t.Fatal("missing fixture owner", err)
	}
	req := httptest.NewRequest("GET", taskVaultPath(f.a), nil)
	token, err := s.issueSession(req, user, 0)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(s.requirePerm(s.apiRoutes()))
	check := func(token string, want int) {
		t.Helper()
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("expected %d got %d", want, w.Code)
		}
	}
	check("", 401)
	check(token, 200)
	t.Setenv("ARTEX_AUTH_VAULT", "locked")
	s.m.vault, err = openVault(f.v.pg)
	if err != nil {
		t.Fatal(err)
	}
	check(token, 403)
}

func TestVaultHTTPIsolation(t *testing.T) {
	f := newVaultFixtureMode(t, "isolated")
	f.send("GET", "/api/traffic", "", 0, 403)
	f.send("GET", fmt.Sprintf("/api/tasks/%d/credentials", f.a), "", 0, 403)
	f.send("POST", fmt.Sprintf("/api/tasks/%d/auth-enrollments", f.a), `{"custody_mode":"reusable","cookie":"forbidden"}`, 0, 422)
	only := f.enroll("task_only")
	f.bind(only, f.b, 409)
	id := f.enroll("reusable")
	a := f.bind(id, f.a, 200)
	f.send("POST", a+"/verify", "{}", f.entry(id).Revision, 200)
	if f.entry(id).State != "verified" {
		t.Fatal("not verified")
	}
	b := f.bind(id, f.b, 200)
	f.send("POST", b+"/verify", "{}", f.entry(id).Revision, 429)
	f.send("POST", b+"/verify", `{"probe_url":"denied"}`, f.entry(id).Revision, 422)
	if !strings.Contains(string(f.send("GET", taskVaultPath(f.b), "", 0, 200)), `"usable":true`) {
		t.Fatal("missing active grant")
	}
	if strings.Contains(string(f.send("GET", taskVaultPath(f.c), "", 0, 200)), "qa_reader") {
		t.Fatal("cross-task metadata")
	}
	f.send("GET", "/api/auth-vault/entries?task_id="+fmt.Sprint(f.b), "", 0, 200)
	f.send("DELETE", a, "", f.entry(id).Revision, 200)
	if _, err := f.v.pg.Exec("DELETE FROM tasks WHERE id=$1", f.a); err != nil {
		t.Fatal(err)
	}
	if f.entry(only).State != "revoked" {
		t.Fatal("orphaned private version")
	}
	if !strings.Contains(string(f.send("GET", taskVaultPath(f.b), "", 0, 200)), `"usable":true`) {
		t.Fatal("source delete broke shared grant")
	}
	path := "/api/auth-vault/entries/" + id
	rev := f.entry(id).Revision
	f.send("POST", path+"/suspend", "{}", rev, 200)
	f.send("POST", path+"/resume", "{}", rev, 412)
	f.send("POST", path+"/resume", "{}", f.entry(id).Revision, 200)
	if f.entry(id).State != "stale" {
		t.Fatal("resume reactivated proof")
	}
	f.send("DELETE", path, "", f.entry(id).Revision, 200)
	if strings.Contains(string(f.send("GET", taskVaultPath(f.b), "", 0, 200)), "qa_reader") {
		t.Fatal("global revocation failed")
	}
	if !strings.Contains(string(f.send("GET", path+"/events", "", 0, 200)), "purged") {
		t.Fatal("no purge audit")
	}
	f.actor += 1000
	f.send("GET", taskVaultPath(f.b), "", 0, 403)
	t.Setenv("ARTEX_AUTH_VAULT", "off")
	disabled, err := openVault(f.v.pg)
	if err != nil || disabled != nil {
		t.Fatal("explicit disable should turn the vault off")
	}
}
