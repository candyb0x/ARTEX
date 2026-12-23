package server

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// Only the first login is short lived. The client cookie and the native JWT
// both outlive the server session. Do not edit a session after login or
// change the process clock: the expiry must actually occur on the server.
const labLifetime = 2 * time.Second
const labCookie = "__Host-session-lab"

type loginLabStore struct{ *db.DB }

func (s loginLabStore) CreateSession(id string, uid int64, exp time.Time, device, ip string) (*db.UserSession, error) {
	if device == "first" {
		exp = time.Now().Add(labLifetime)
	}
	return s.DB.CreateSession(id, uid, exp, device, ip)
}

// Browser cookies are specific to the test site. The Bearer variant uses
// ARTEX's own login, identity and logout handlers. Neither client accepts
// user-supplied addresses or credentials, or sends data through a proxy.
type loginLab struct {
	pg       *db.DB
	site     *httptest.Server
	account  *db.User
	password string
	cookie   bool
}

func startLoginLab(t *testing.T, f *vaultFixture, cookie bool) *loginLab {
	pg := f.v.pg
	t.Helper()
	password := rand.Text()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	user, err := pg.CreateUser(db.NewUser{Username: av.Actor, PasswordHash: string(hash)})
	if err != nil {
		t.Fatal(err)
	}
	store := loginLabStore{pg}
	if _, err := pg.Exec(`INSERT INTO auth_vault_acl(user_id,task_id,permission,expires_at)
 SELECT $1,id,'manage_auth',now()+interval '1 hour' FROM tasks WHERE id IN ($2,$3,$4)`, user.ID, f.a, f.b, f.c); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, vault: f.v}, sessions: store, jwtKey: []byte(rand.Text() + rand.Text()), loginLimit: newLoginLimiter(time.Now)}
	api := newAPIMux()
	s.registerVault(api)
	vault := s.requirePerm(api)
	mux := http.NewServeMux()
	deny := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }
	if cookie {
		// The regular ARTEX console deliberately accepts only Bearer. Keep this
		// tiny cookie application entirely in the loopback test binary.
		mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
			var form struct{ Username, Password string }
			if json.NewDecoder(r.Body).Decode(&form) != nil || form.Username != user.Username || bcrypt.CompareHashAndPassword(hash, []byte(form.Password)) != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			sid := rand.Text()
			if _, err := store.CreateSession(sid, user.ID, time.Now().Add(time.Hour), r.UserAgent(), "127.0.0.1"); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: labCookie, Value: sid, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
			w.WriteHeader(http.StatusOK)
		})
		requireSession := func(next func(http.ResponseWriter, *http.Request, *db.UserSession)) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				c, err := r.Cookie(labCookie)
				if err != nil {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				row, err := pg.GetSession(c.Value)
				if err != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if row == nil || !row.Active(time.Now()) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				// This site's authentication middleware sets the same verified
				// principal for all handlers. It knows nothing about vault entries.
				p := Principal{UserID: row.UserID, Username: row.Username, Method: AuthPassword, SessionID: row.ID, ExpiresAt: row.ExpiresAt}
				next(w, withPrincipal(r, p), row)
			}
		}
		mux.HandleFunc("GET /api/me", requireSession(func(w http.ResponseWriter, r *http.Request, _ *db.UserSession) { s.me(w, r) }))
		mux.HandleFunc("/api/tasks/", requireSession(func(w http.ResponseWriter, r *http.Request, _ *db.UserSession) { vault.ServeHTTP(w, r) }))
		mux.HandleFunc("/api/auth-vault/", requireSession(func(w http.ResponseWriter, r *http.Request, _ *db.UserSession) { vault.ServeHTTP(w, r) }))
		mux.HandleFunc("GET /restricted", requireSession(func(w http.ResponseWriter, r *http.Request, _ *db.UserSession) { deny(w, r) }))
		mux.HandleFunc("POST /api/auth/logout", requireSession(func(w http.ResponseWriter, _ *http.Request, row *db.UserSession) {
			if ok, err := pg.RevokeSession(row.ID); err != nil || !ok {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: labCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
			w.WriteHeader(http.StatusNoContent)
		}))
	} else {
		mux.Handle("/api/tasks/", s.requireAuth(vault))
		mux.Handle("/api/auth-vault/", s.requireAuth(vault))
		mux.HandleFunc("POST /api/auth/login", s.authLogin)
		mux.Handle("GET /api/me", s.requireAuth(http.HandlerFunc(s.me)))
		mux.Handle("GET /restricted", s.requireAuth(http.HandlerFunc(deny)))
		mux.HandleFunc("POST /api/auth/logout", s.authLogout)
	}
	site := httptest.NewTLSServer(mux)
	t.Cleanup(site.Close)
	if !site.Listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
		t.Fatal("test site is not local")
	}
	return &loginLab{pg: pg, site: site, account: user, password: password, cookie: cookie}
}

type labClient struct {
	lab         *loginLab
	http        *http.Client
	device      string
	bearer      string
	tokenExpiry time.Time
}

func (l *loginLab) client(t *testing.T) *labClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := l.site.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	t.Cleanup(tr.CloseIdleConnections)
	return &labClient{lab: l, http: &http.Client{Jar: jar, Transport: tr, Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *labClient) call(t *testing.T, method, path string, body []byte) *http.Response {
	t.Helper()
	return c.request(t, method, path, body, 0)
}

func (c *labClient) request(t *testing.T, method, path string, body []byte, revision int64) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, c.lab.site.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", c.device)
	if method == http.MethodPost && path != "/api/auth/login" && path != "/api/auth/logout" {
		req.Header.Set("Idempotency-Key", uuid.NewString())
		if revision > 0 {
			req.Header.Set("If-Match", fmt.Sprint(revision))
		}
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if path != "/api/auth/login" && c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (c *labClient) login(t *testing.T, device, password string) int {
	t.Helper()
	c.device = device
	body, err := json.Marshal(map[string]string{"username": av.Actor, "password": password})
	if err != nil {
		t.Fatal(err)
	}
	r := c.call(t, "POST", "/api/auth/login", body)
	defer r.Body.Close()
	if r.StatusCode == http.StatusOK && !c.lab.cookie {
		var out struct{ Token string }
		if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&out) != nil || out.Token == "" {
			t.Fatal("login did not issue a token")
		}
		c.bearer = out.Token
	}
	return r.StatusCode
}

func (c *labClient) hasMaterial(t *testing.T) bool {
	t.Helper()
	if !c.lab.cookie {
		return c.bearer != "" && (c.tokenExpiry.IsZero() || time.Now().Before(c.tokenExpiry))
	}
	u, err := url.Parse(c.lab.site.URL)
	if err != nil {
		t.Fatal(err)
	}
	return len(c.http.Jar.Cookies(u)) == 1
}

// Ground truth comes from PostgreSQL, not the response or the vault. The
// client label is unique per login in this disposable DB. No session
// identifiers enter the result or logs.
func (c *labClient) truth(t *testing.T) string {
	t.Helper()
	var state string
	err := c.lab.pg.QueryRowContext(t.Context(), `SELECT CASE WHEN count(*)=0 THEN 'absent'
 WHEN count(*)>1 THEN 'ambiguous' WHEN bool_or(s.revoked_at IS NOT NULL) THEN 'revoked'
 WHEN bool_or(s.expires_at<=clock_timestamp()) THEN 'expired'
 WHEN bool_or(u.disabled_at IS NOT NULL) THEN 'disabled' ELSE 'active' END
 FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE u.id=$1 AND s.user_agent=$2`, c.lab.account.ID, c.device).Scan(&state)
	if err != nil || state == "ambiguous" {
		t.Fatal("session oracle unavailable or not unique", err)
	}
	return state
}

// Enroll through the public management routes on the same HTTPS connection
// pool as the normal signed-in client. No session identifier, expiration,
// outcome, or expected state can be supplied in these requests.
func (c *labClient) register(t *testing.T, f *vaultFixture, task int64) labGrant {
	t.Helper()
	post := func(path string, payload any, rev int64, dst any) {
		t.Helper()
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		r := c.request(t, http.MethodPost, path, data, rev)
		defer r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("management operation status=%d", r.StatusCode)
		}
		if dst != nil && json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(dst) != nil {
			t.Fatal("bad management result")
		}
	}
	var enrollment struct {
		EntryID string `json:"entry_id"`
	}
	base := taskVaultPath(task)
	post(fmt.Sprintf("/api/tasks/%d/auth-enrollments", task), map[string]string{"custody_mode": "task_only"}, 0, &enrollment)
	if !vaultUUID(enrollment.EntryID) {
		t.Fatal("no entry")
	}
	var binding struct {
		ID string `json:"binding_id"`
	}
	post(base, vaultBindRequest{ID: enrollment.EntryID, Version: 1, Policy: 1, Key: "qa_reader", Operations: []string{av.Operation}, Tools: []string{av.Tool}, Until: time.Now().Add(time.Hour)}, 1, &binding)
	if !vaultUUID(binding.ID) {
		t.Fatal("no binding")
	}
	post(base+"/"+binding.ID+"/verify", struct{}{}, 1, nil)
	return labGrant{worker: f.worker(task), entryID: enrollment.EntryID}
}

type labGrant struct {
	worker  *syntheticWorker
	entryID string
}

func (g labGrant) allowed(t *testing.T) bool {
	t.Helper()
	w := g.worker
	result, err := w.run.ReadSyntheticProfile(w.ctx, w.ri, "qa_reader")
	if err != nil {
		t.Fatal(err)
	}
	switch result.Reason {
	case "OK", "VERIFICATION_REQUIRED", "REVOKED", "BINDING_REQUIRED":
	default:
		t.Fatalf("unexpected denial unrelated to authentication: %s", result.Reason)
	}
	return result.Allowed
}

type labMatrix struct{ tp, tn, fp, fn int }

func (s *labMatrix) add(actual, predicted bool) {
	switch {
	case actual && predicted:
		s.tp++
	case actual:
		s.fn++
	case predicted:
		s.fp++
	default:
		s.tn++
	}
}

func (s labMatrix) report(t *testing.T, arm string) {
	t.Helper()
	n := s.tp + s.tn + s.fp + s.fn
	if n != 4 || s.tp+s.fn != 2 || s.tn+s.fp != 2 {
		t.Fatalf("unexpected checkpoint mix: %+v", s)
	}
	t.Logf("LOGIN_METRIC arm=%s n=%d TP=%d TN=%d FP=%d FN=%d accuracy=%.2f%% FPR=%.2f%% FNR=%.2f%%", arm, n, s.tp, s.tn, s.fp, s.fn,
		100*float64(s.tp+s.tn)/float64(n), 100*float64(s.fp)/float64(s.fp+s.tn), 100*float64(s.fn)/float64(s.fn+s.tp))
}

func (c *labClient) identity(t *testing.T) (int, bool) {
	t.Helper()
	r := c.call(t, "GET", "/api/me", nil)
	defer r.Body.Close()
	match := false
	switch r.StatusCode {
	case http.StatusUnauthorized:
	case http.StatusOK:
		var who meResponse
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&who) != nil {
			t.Fatal("invalid /me body")
		}
		match = who.ID == c.lab.account.ID && who.Username == av.Actor
		if !c.lab.cookie {
			if who.ExpiresAt.IsZero() {
				t.Fatal("missing JWT expiry")
			}
			c.tokenExpiry = who.ExpiresAt
		}
	default:
		t.Fatalf("unexpected /me status %d", r.StatusCode)
	}
	return r.StatusCode, match
}

func TestVaultLoopbackLoginLifecycle(t *testing.T) {
	for _, mode := range []string{"cookie", "bearer"} {
		t.Run(mode, func(t *testing.T) {
			f := newVaultFixture(t)
			site := startLoginLab(t, f, mode == "cookie")
			client := site.client(t)
			var vault, identity labMatrix
			// No permission changes on the active checkpoints. A new registration
			// belongs to a new login lifetime and is never shared with session #1.
			score := func(step, wantState string, g labGrant) {
				t.Helper()
				initial := client.truth(t)
				// Ask the real worker before GET /api/me. No statement in this test
				// forwards a status code, logout signal or Cookie change to the vault.
				decision := g.allowed(t)
				var state string
				var activeLeases int
				if err := f.v.pg.QueryRow(`SELECT v.state,
  (SELECT count(*) FROM auth_run_leases l JOIN task_auth_sessions b ON b.id=l.binding_id
   WHERE b.entry_id=v.entry_id AND l.revoked_at IS NULL)
  FROM auth_vault_versions v WHERE v.entry_id=$1 AND v.version=1`, g.entryID).Scan(&state, &activeLeases); err != nil {
					t.Fatal(err)
				}
				status, match := client.identity(t)
				actual := client.truth(t)
				if initial != actual || actual != wantState {
					t.Fatalf("%s: unexpected session states %s / %s", step, initial, actual)
				}
				active := actual == "active"
				if active != match {
					t.Errorf("%s: identity service disagrees with SQL", step)
				}
				identity.add(active, match)
				vault.add(active, decision)
				t.Logf("LOGIN_POINT step=%s truth=%s http=%d allowed=%t vault=%s leases=%d", step, actual, status, decision, state, activeLeases)
				if decision != active || active != (activeLeases > 0) {
					t.Errorf("%s: decision=%t leases=%d actual=%t", step, decision, activeLeases, active)
				}
				if (active && state != "verified") || (!active && state != actual) {
					t.Errorf("%s: state=%s, expected %s", step, state, actual)
				}
			}

			// Controls outside the denominator: neither has a provisioned identity.
			client.device = "guest"
			if status, _ := client.identity(t); status != 401 || client.truth(t) != "absent" {
				t.Fatal("guest received an identity")
			}
			if client.login(t, "bad-password", rand.Text()) != 401 || client.hasMaterial(t) || client.truth(t) != "absent" {
				t.Fatal("invalid credentials created a session")
			}

			if status, _ := client.identity(t); status != 401 {
				t.Fatal("invalid login not rejected")
			}
			peer := site.client(t)
			if peer.login(t, "peer", site.password) != 200 {
				t.Fatal("peer login failed")
			}
			other := peer.register(t, f, f.c)
			if !other.allowed(t) {
				t.Fatal("peer not active")
			}
			if client.login(t, "first", site.password) != 200 || !client.hasMaterial(t) {
				t.Fatal("first login failed")
			}
			first := client.register(t, f, f.a)
			score("login", "active", first)

			// A denied operation must not terminate a valid identity.
			limited := client.call(t, "GET", "/restricted", nil)
			limited.Body.Close()
			if limited.StatusCode != 403 || !first.allowed(t) || client.truth(t) != "active" {
				t.Fatal("permission denial did not preserve login")
			}
			// The application issues the login and PostgreSQL provides ground
			// truth. Allow both clocks to cross the original deadline. Never
			// poll the worker for a preferred answer or edit any expiry.
			var expires, dbNow time.Time
			if err := site.pg.QueryRowContext(t.Context(), `SELECT expires_at,clock_timestamp()
 FROM user_sessions WHERE user_id=$1 AND user_agent=$2`, site.account.ID, client.device).Scan(&expires, &dbNow); err != nil {
				t.Fatal(err)
			}
			wait := max(labLifetime, expires.Sub(dbNow))
			if wait > 2*labLifetime {
				t.Fatalf("unexpected login deadline or excessive clock skew: %v", wait)
			}
			timer := time.NewTimer(wait + 50*time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-t.Context().Done():
				t.Fatal("expiry wait cancelled")
			}
			if !client.hasMaterial(t) {
				t.Fatal("client lost the cookie or JWT before server expiry")
			}
			score("expired", "expired", first)

			if client.login(t, "second", site.password) != 200 || !client.hasMaterial(t) {
				t.Fatal("second login failed")
			}
			second := client.register(t, f, f.b)
			score("relogin", "active", second)
			if first.allowed(t) {
				t.Fatal("re-login revived the previous grant")
			}
			if !other.allowed(t) {
				t.Fatal("expiry affected peer")
			}
			logout := client.call(t, "POST", "/api/auth/logout", nil)
			logout.Body.Close()
			cleared := false
			for _, c := range logout.Cookies() {
				if c.Name == labCookie && c.MaxAge < 0 {
					cleared = true
				}
			}
			if logout.StatusCode != 204 || cleared != site.cookie || site.cookie && client.hasMaterial(t) {
				t.Fatal("logout did not meet session contract")
			}
			score("logout", "revoked", second)
			if status, match := peer.identity(t); status != 200 || !match || peer.truth(t) != "active" || !other.allowed(t) {
				t.Fatal("logout affected independent session")
			}
			// A signed-out client loses history access. An independent login
			// of the same owner can still audit the two ended grants.
			denied := client.call(t, "GET", vaultHistory, nil)
			denied.Body.Close()
			if denied.StatusCode != http.StatusUnauthorized {
				t.Fatal("signed-out client retained history access")
			}
			history := peer.call(t, "GET", vaultHistory, nil)
			defer history.Body.Close()
			var report struct{ Entries []vaultEntryView }
			if history.StatusCode != 200 || history.Header.Get("Cache-Control") != "no-store" ||
				json.NewDecoder(history.Body).Decode(&report) != nil || len(report.Entries) != 2 {
				t.Fatal("missing private login history")
			}
			for _, row := range report.Entries {
				want := map[string]string{first.entryID: "LOGIN_EXPIRED", second.entryID: "LOGIN_REVOKED"}[row.ID]
				if want == "" || row.EndedAt == nil || row.LinkedTasks != 0 {
					t.Fatal("unexpected identity in ended history")
				}
				events := peer.call(t, "GET", "/api/auth-vault/entries/"+row.ID+"/events", nil)
				data, err := io.ReadAll(events.Body)
				events.Body.Close()
				if err != nil || events.StatusCode != 200 || !bytes.Contains(data, []byte(want)) {
					t.Fatalf("expected termination reason %s", want)
				}
			}
			t.Log("LOGIN_CONTROLS guest=401 failed_login=401 restricted=403 client_retained_material_on_expiry=true logout=204 peer=active")
			identity.report(t, "local_identity_endpoint")
			vault.report(t, "automatic_lifecycle")
		})
	}
}
