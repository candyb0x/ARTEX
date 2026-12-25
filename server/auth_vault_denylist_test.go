package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/Autumn-27/artex/traffic"
	"github.com/google/uuid"
)

func makeTestJWT(t *testing.T, sub string, exp time.Time) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	body, err := json.Marshal(map[string]any{"iss": "test-issuer", "sub": sub, "exp": exp.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	pay := base64.RawURLEncoding.EncodeToString(body)
	sig := base64.RawURLEncoding.EncodeToString([]byte("test-signature-bytes"))
	return hdr + "." + pay + "." + sig
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startLiveVaultFixture(t *testing.T) (*vaultFixture, *traffic.Traffic, context.CancelFunc) {
	t.Helper()
	f := newVaultFixtureMode(t, "live")
	tr, err := traffic.Open(t.TempDir(), freeLocalAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	f.v.traffic = tr
	tr.SetAuthObserver(&traffic.AuthObserver{
		Capture: f.v.captureTraffic,
		OnDrop:  f.v.recordQueueFull,
	})
	go func() { _ = tr.Start() }()
	t.Cleanup(func() { _ = tr.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for !tr.Listening() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !tr.Listening() {
		t.Fatal("recording proxy failed to start listening")
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.v.start(ctx)
	t.Cleanup(func() {
		cancel()
		f.v.wait()
	})
	return f, tr, cancel
}

func TestVaultDefaultEnabledWithoutEnvVars(t *testing.T) {
	f := newVaultFixtureMode(t, "live")
	pg := f.v.pg

	t.Setenv("ARTEX_AUTH_VAULT", "")
	t.Setenv("ARTEX_AUTH_VAULT_ADMINS", "")
	v, err := openVault(pg)
	if err != nil {
		t.Fatalf("default openVault failed without env vars: %v", err)
	}
	if v == nil || !v.enabled || !v.live || v.strict {
		t.Fatalf("expected default live vault enabled=true live=true strict=false, got %+v", v)
	}
	if !v.isAdmin(f.actor) {
		t.Fatalf("expected default break-glass admin %d to be recognized", f.actor)
	}
	if owner := v.resolveDefaultOwner(context.Background()); owner != f.actor {
		t.Fatalf("expected default owner %d, got %d", f.actor, owner)
	}

	// Explicit invalid admin env still fails closed.
	for _, key := range []string{"0", "123456789", "bad"} {
		t.Setenv("ARTEX_AUTH_VAULT_ADMINS", key)
		if got, err := openVault(pg); got != nil || err == nil {
			t.Fatalf("invalid ARTEX_AUTH_VAULT_ADMINS=%q accepted", key)
		}
	}

	// Explicit off still disables cleanly.
	t.Setenv("ARTEX_AUTH_VAULT_ADMINS", "")
	t.Setenv("ARTEX_AUTH_VAULT", "off")
	off, err := openVault(pg)
	if err != nil || off != nil {
		t.Fatalf("expected ARTEX_AUTH_VAULT=off to disable vault, got v=%v err=%v", off, err)
	}
}

func TestVaultDefaultCaptureAllAndAgentEndToEndWithoutAllowlist(t *testing.T) {
	f, tr, _ := startLiveVaultFixture(t)

	var receivedCookie string
	var receivedBearer string
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{
				Name: "session_id", Value: "live-cookie-secret-999",
				Path: "/", HttpOnly: true, Secure: true, MaxAge: 3600,
			})
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/protected":
			if c, err := r.Cookie("session_id"); err == nil && c.Value == "live-cookie-secret-999" {
				receivedCookie = c.Value
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"user":"alice","secret_page":true}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/jwt-protected":
			auth := r.Header.Get("Authorization")
			if strings.HasPrefix(auth, "Bearer ") {
				receivedBearer = auth
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"ok":true}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer target.Close()

	proxyCAPEM, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(proxyCAPEM)
	clientPool.AddCert(target.Certificate())

	vaultPool := x509.NewCertPool()
	vaultPool.AddCert(target.Certificate())
	oldPool := vaultRootCAs.Swap(vaultPool)
	oldAllowLocal := vaultAllowLocalForTest.Swap(true)
	t.Cleanup(func() {
		vaultRootCAs.Store(oldPool)
		vaultAllowLocalForTest.Store(oldAllowLocal)
	})

	proxyURL, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: clientPool, InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	defer client.CloseIdleConnections()

	// 1. Send login + JWT requests through proxy with ZERO allowlist and ZERO denylist configured.
	resp, err := client.Post(target.URL+"/login", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("proxy /login failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	jwtToken := makeTestJWT(t, "alice@target.test", time.Now().Add(time.Hour))
	jwtReq, _ := http.NewRequest("GET", target.URL+"/jwt-protected", nil)
	jwtReq.Header.Set("Authorization", "Bearer "+jwtToken)
	resp2, err := client.Do(jwtReq)
	if err != nil {
		t.Fatalf("proxy /jwt-protected failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	resp2.Body.Close()

	// 2. Wait for the parallel auth capture workers to persist both active entries.
	tu, _ := url.Parse(target.URL)
	targetHost := tu.Hostname()
	deadline := time.Now().Add(5 * time.Second)
	var cookieEntryID string
	for time.Now().Before(deadline) {
		var entries []struct {
			ID       string `json:"id"`
			AuthKind string `json:"auth_kind"`
			State    string `json:"state"`
			ActorRef string `json:"actor_ref"`
			Host     string `json:"host"`
		}
		var listResp struct {
			Entries json.RawMessage `json:"entries"`
		}
		raw := f.send("GET", "/api/auth-vault/entries", "", 0, 200)
		if json.Unmarshal(raw, &listResp) == nil && json.Unmarshal(listResp.Entries, &entries) == nil && len(entries) >= 2 {
			for _, e := range entries {
				if e.AuthKind == "cookie" && e.State == "verified" && e.Host == targetHost {
					cookieEntryID = e.ID
				}
			}
			if cookieEntryID != "" {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if cookieEntryID == "" {
		t.Fatal("expected cookie session to be automatically captured and activated without allowlist")
	}

	// Verify primary traffic monitor recorded full exchanges in parallel (not metadata-only).
	recs, err := tr.Search(tu.Hostname(), 0, 10)
	if err != nil || len(recs) < 2 {
		t.Fatalf("expected primary traffic monitor to record exchanges in parallel, got len=%d err=%v", len(recs), err)
	}

	// 3. Verify Agent immediately discovers, auto-acquires and calls ManagedHTTP.
	var expID int64
	if err := f.v.pg.QueryRow("SELECT exploration_id FROM tasks WHERE id=$1", f.a).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	claimToken := "claim-" + uuid.NewString()
	var intentID int64
	if err := f.v.pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,state,unclaim_token)
 VALUES($1,'intent','running',$2) RETURNING id`, expID, claimToken).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	run, err := f.v.scope(context.Background(), f.a)
	if err != nil {
		t.Fatal(err)
	}
	run.claim = claimToken
	ri := agent.RunInfo{TaskID: f.a, ExplorationID: expID, IntentID: intentID, RunID: uuid.NewString()}
	ctx := agent.WithRunInfo(context.Background(), ri)

	listed, err := run.ListAuthSessionsFor(ctx, ri, targetHost, "")
	if err != nil {
		t.Fatalf("ListAuthSessionsFor failed: %v", err)
	}
	if len(listed.Available) < 2 {
		t.Fatalf("expected >=2 available captured sessions for %s, got %+v", targetHost, listed)
	}

	acq, err := run.AcquireAuthSession(ctx, ri, agent.AcquireAuthSessionRequest{
		EntryID: cookieEntryID, Host: targetHost, Origin: target.URL,
	})
	if err != nil {
		t.Fatalf("AcquireAuthSession failed: %v", err)
	}
	if acq.Status != "bound" || !acq.Usable || acq.SessionKey == "" {
		t.Fatalf("expected immediate auto-bound usable session, got %+v", acq)
	}

	mres, err := run.ManagedHTTP(ctx, ri, agent.ManagedHTTPRequest{
		SessionKey: acq.SessionKey,
		Method:     "GET",
		URL:        target.URL + "/protected",
	})
	if err != nil {
		t.Fatalf("ManagedHTTP failed: %v", err)
	}
	if mres.TargetStatus != 200 || mres.Sent == nil || !*mres.Sent || !mres.Usable || mres.Reason != "OK" {
		t.Fatalf("expected ManagedHTTP 200 OK, got %+v", mres)
	}
	if receivedCookie != "live-cookie-secret-999" {
		t.Fatalf("target did not receive real injected cookie, got %q", receivedCookie)
	}
	if receivedBearer != "Bearer "+jwtToken {
		t.Fatalf("sanity check: proxy jwt exchange should have hit target, got %q", receivedBearer)
	}
}

func TestVaultDenylistBlocksDomainsSubdomainsAndRuntimeAndVerify(t *testing.T) {
	f := newVaultFixtureMode(t, "live")
	ctx, cancel := context.WithCancel(context.Background())
	f.v.start(ctx)
	t.Cleanup(func() {
		cancel()
		f.v.wait()
	})

	addRule := func(body string) (string, int64) {
		t.Helper()
		raw := f.send("POST", "/api/auth-vault/denylist", body, 0, 200)
		var resp struct {
			Entry db.VaultDenylistEntry `json:"entry"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil || resp.Entry.ID == "" {
			t.Fatalf("bad denylist add response: %s (%v)", string(raw), err)
		}
		return resp.Entry.ID, resp.Entry.Revision
	}
	blockedID, blockedRev := addRule(`{"pattern":"blocked.test","note":"skip personal"}`)
	_, _ = addRule(`{"pattern":"*.subonly.test"}`)
	_, _ = addRule(`{"pattern":"exact.test","exact_host":true}`)

	var listResp struct {
		Denylist []db.VaultDenylistEntry `json:"denylist"`
	}
	if err := json.Unmarshal(f.send("GET", "/api/auth-vault/denylist", "", 0, 200), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Denylist) != 3 {
		t.Fatalf("expected 3 denylist rules, got %d", len(listResp.Denylist))
	}

	ingestOne := func(rawURL, cookieVal string) {
		t.Helper()
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		err = f.v.ingestExchange(context.Background(), traffic.AuthTraffic{
			FlowID:         uuid.NewString(),
			ObservedAt:     time.Now().UTC(),
			Method:         "GET",
			URL:            u,
			RequestHeader:  http.Header{"Cookie": {"sid=" + cookieVal}},
			ResponseStatus: 200,
			ResponseHeader: http.Header{},
		})
		if err != nil {
			t.Fatalf("ingestExchange(%s): %v", rawURL, err)
		}
	}

	// Denied targets:
	ingestOne("https://blocked.test/app", "deny-1")
	ingestOne("https://a.b.blocked.test/app", "deny-2")
	ingestOne("https://api.subonly.test/app", "deny-3")
	ingestOne("https://exact.test/app", "deny-4")

	// Allowed targets:
	ingestOne("https://allowed.test/app", "allow-1")
	ingestOne("https://subonly.test/app", "allow-2")
	ingestOne("https://sub.exact.test/app", "allow-3")

	var entriesResp struct {
		Entries []struct {
			ID       string `json:"id"`
			Host     string `json:"host"`
			Revision int64  `json:"revision"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(f.send("GET", "/api/auth-vault/entries", "", 0, 200), &entriesResp); err != nil {
		t.Fatal(err)
	}
	gotHosts := map[string]bool{}
	var allowedEntryID string
	var allowedEntryRev int64
	for _, e := range entriesResp.Entries {
		gotHosts[e.Host] = true
		if e.Host == "allowed.test" {
			allowedEntryID = e.ID
			allowedEntryRev = e.Revision
		}
	}
	for _, want := range []string{"allowed.test", "subonly.test", "sub.exact.test"} {
		if !gotHosts[want] {
			t.Fatalf("expected %s to be captured, got hosts=%v", want, gotHosts)
		}
	}
	for _, denied := range []string{"blocked.test", "a.b.blocked.test", "api.subonly.test", "exact.test"} {
		if gotHosts[denied] {
			t.Fatalf("denylisted host %s was captured unexpectedly", denied)
		}
	}

	// Dynamically blacklisting an already-captured host immediately hides it
	// from Agent discovery AND blocks entry-level verification even if an origin contract exists.
	f.send("POST", "/api/auth-vault/origins", `{"origin":"https://allowed.test","verify_url":"https://allowed.test/me","verify_method":"GET","verify_status":200,"verify_body_path":"user"}`, 0, 200)
	var expID int64
	if err := f.v.pg.QueryRow("SELECT exploration_id FROM tasks WHERE id=$1", f.a).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	run, err := f.v.scope(context.Background(), f.a)
	if err != nil {
		t.Fatal(err)
	}
	ri := agent.RunInfo{TaskID: f.a, ExplorationID: expID, RunID: uuid.NewString()}
	rctx := agent.WithRunInfo(context.Background(), ri)

	before, err := run.ListAuthSessionsFor(rctx, ri, "allowed.test", "")
	if err != nil || len(before.Available) != 1 {
		t.Fatalf("expected allowed.test available before denylisting, got %+v err=%v", before, err)
	}
	_, _ = addRule(`{"pattern":"allowed.test"}`)
	after, err := run.ListAuthSessionsFor(rctx, ri, "allowed.test", "")
	if err != nil || len(after.Available) != 0 {
		t.Fatalf("expected allowed.test hidden after denylisting, got %+v err=%v", after, err)
	}
	// Entry-level verify must also respect the denylist (SCOPE_DENIED 409).
	verifyBody := f.send("POST", "/api/auth-vault/entries/"+allowedEntryID+"/verify", "{}", allowedEntryRev, 409)
	if !strings.Contains(string(verifyBody), "SCOPE_DENIED") {
		t.Fatalf("expected SCOPE_DENIED on denylisted entry verify, got %s", string(verifyBody))
	}

	// Updating and deleting "blocked.test" rule re-enables capture immediately.
	uri := "/api/auth-vault/denylist/" + blockedID
	f.send("PUT", uri, `{"note":"changed"}`, blockedRev, 200)
	f.send("DELETE", uri, "", blockedRev, 412)
	f.send("DELETE", uri, "", blockedRev+1, 200)
	ingestOne("https://sub.blocked.test/app", "now-allowed")
	var entriesAfter struct {
		Entries []struct {
			Host string `json:"host"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(f.send("GET", "/api/auth-vault/entries", "", 0, 200), &entriesAfter); err != nil {
		t.Fatal(err)
	}
	foundReenabled := false
	for _, e := range entriesAfter.Entries {
		if e.Host == "sub.blocked.test" {
			foundReenabled = true
		}
	}
	if !foundReenabled {
		t.Fatalf("expected sub.blocked.test to be captured after deleting denylist rule, entries=%+v", entriesAfter.Entries)
	}
}

func TestVaultTaskRefusalPersists(t *testing.T) {
	for _, mode := range []string{"live", "live_strict"} {
		t.Run(mode, func(t *testing.T) {
			f := newVaultFixtureMode(t, mode)
			var actor int64
			if err := f.v.pg.QueryRow("INSERT INTO users(username) VALUES ('local-reviewer') RETURNING id").Scan(&actor); err != nil {
				t.Fatal(err)
			}
			m := &Manager{pg: f.v.pg, vault: f.v, tasks: map[string]*Task{}}
			s := &Server{m: m, engine: NewEngine(m)}
			prev := taskCreateLaunchHook
			defer func() { taskCreateLaunchHook = prev }()
			taskCreateLaunchHook = func(*Server, *Task, string, bool) {}
			for _, tc := range []struct {
				user        int64
				field       string
				status      int
				wantEnabled bool
				revision    int64
			}{
				{actor, `,"auto_bind_vault_scope":false`, 201, false, 1},
				{f.actor, `,"auto_bind_vault_scope":false`, 201, false, 1},
				{actor, "", 201, mode == "live", 0},
				{actor, `,"auto_bind_vault_scope":true`, 403, false, 0},
			} {
				key := uuid.NewString()
				body := `{"description":"local consent check","goal":"Offline form check [targetless]"` + tc.field + "}"
				req := httptest.NewRequest("POST", "/api/tasks", strings.NewReader(body))
				req.Header.Set("Idempotency-Key", key)
				req = withPrincipal(req, Principal{UserID: tc.user, Method: AuthPassword})
				rec := httptest.NewRecorder()
				s.createTask(rec, req)
				if rec.Code != tc.status {
					t.Fatalf("user=%d field=%q expected %d, got %d", tc.user, tc.field, tc.status, rec.Code)
				}
				if tc.status == 403 {
					continue
				}
				var id int64
				if err := f.v.pg.QueryRow("SELECT task_id FROM task_create_requests WHERE request_id=$1", key).Scan(&id); err != nil {
					t.Fatal(err)
				}
				raw := f.send("GET", fmt.Sprintf("/api/tasks/%d/auth-policy", id), "", 0, 200)
				var policy struct {
					Enabled  *bool `json:"auto_bind_vault_scope"`
					Revision int64 `json:"revision"`
				}
				if err := json.Unmarshal(raw, &policy); err != nil || policy.Enabled == nil || *policy.Enabled != tc.wantEnabled || policy.Revision != tc.revision {
					t.Fatalf("policy mismatch for %q: got enabled=%v rev=%d want enabled=%v rev=%d (%v)", tc.field, policy.Enabled, policy.Revision, tc.wantEnabled, tc.revision, err)
				}
			}
		})
	}
}

func TestVaultDenylistConcurrentRefreshFailsClosed(t *testing.T) {
	v := &vaultService{}
	entered, release := make(chan struct{}), make(chan struct{})
	v.denylistLoadFn = func(ctx context.Context, ids []int64) ([]av.DenylistRule, error) {
		close(entered)
		<-release
		return nil, nil
	}
	rejected := make(chan bool, 1)
	go func() {
		blocked, err := v.isCaptureDenied(t.Context(), "https://example.invalid", "example.invalid")
		rejected <- blocked && err != nil
	}()
	<-entered
	v.invalidateDenylistCache()
	close(release)
	if !<-rejected {
		t.Fatal("out-of-date result was accepted")
	}
}

func TestVaultDenylistIncompleteDecisionFailsClosed(t *testing.T) {
	for _, tc := range []string{"missing", "ambiguous", "failed", "invalidated"} {
		t.Run(tc, func(t *testing.T) {
			v := &vaultService{admins: map[int64]bool{1: true}, strict: true}
			v.extractAllowedFn = func(context.Context, string, string, []int64) (bool, error) { return true, nil }
			v.extractConfigsFn = func(context.Context, string, string) ([]ingestConfig, error) {
				switch tc {
				case "missing":
					return nil, nil
				case "ambiguous":
					return []ingestConfig{{owner: 1}, {owner: 2}}, nil
				case "failed":
					return nil, errors.New("unavailable")
				default:
					v.invalidateExtractCache()
					return []ingestConfig{{owner: 1}}, nil
				}
			}
			d := v.refreshExtractDecision(t.Context(), "key", "https://example.invalid", "example.invalid", v.extractEpoch.Load())
			if d.allowed || v.extractCache["key"].allowed {
				t.Error("incomplete or stale decision granted access")
			}
		})
	}
}
