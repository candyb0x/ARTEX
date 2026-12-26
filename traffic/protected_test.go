package traffic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic/rewrite"
	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/sirupsen/logrus"
)

func protectedTraffic(t *testing.T, dir string) *Traffic {
	t.Helper()
	tr, err := OpenProtected(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Error(err)
		}
	})
	if !tr.ProtectedMode() || tr.fts || tr.ftsq != nil || tr.proxy.Opts.SslInsecure || len(tr.Tools()) != 0 {
		t.Fatal("unsafe protected recorder configuration")
	}
	return tr
}

func TestProtectedCaptureHasOnlyAttributedHeaderPresence(t *testing.T) {
	tr := protectedTraffic(t, t.TempDir())
	s := tr.proxy.Addons[0].(*sink)
	var observed []ProtectedObservation
	start := time.Now().Add(-time.Minute)
	tr.SetProtectedObserver(func(o ProtectedObservation) {
		observed = append(observed, o)
	})
	for _, task := range []string{"", "0", "001", "test", "-1", "+42", "9223372036854775808", "42"} {
		f := newFlow("fixture.invalid", "GET", "/ignored?value=demo", nil, nil)
		cc := &mproxy.ClientConn{Id: uuid.New()}
		f.ConnContext = &mproxy.ConnContext{ClientConn: cc}
		f.Id = uuid.New()
		f.StartTime = start
		f.Request.Header["X-Task-Id"] = []string{"28"}
		f.Request.Header["aUtHoRiZaTion"] = []string{"synthetic-marker"}
		f.Response.Header["sEt-coOKIE"] = []string{"theme=demo", "lang=zh"}
		f.Response.StatusCode = 403
		if task != "" {
			tr.routes.Store(cc.Id, &upstreamRoute{taskID: task, chained: true})
		}
		s.Requestheaders(f)
		if !f.Stream {
			t.Fatal("protected proxy buffered a body")
		}
		tr.connClosed(cc)
		s.Responseheaders(f)
		if _, exists := tr.flowTasks.Load(keyOf(f)); exists {
			t.Fatal("retained a completed observation")
		}
	}
	if len(observed) != 1 {
		t.Fatalf("count = %d, want 1", len(observed))
	}
	o := observed[0]
	if o.TaskID != "42" || o.HasCookie || !o.SetsCookie || !o.HasAuthorization || o.Status != 403 || !o.ObservedAt.Equal(start) || o.ObservedAt.Location() != time.UTC {
		t.Fatal("lost attribution, header presence, or original status")
	}
	if _, err := uuid.Parse(o.EventID); err != nil {
		t.Fatal("invalid server event id")
	}

	f := newFlow("fixture.invalid", "GET", "/", nil, nil)
	f.Id = uuid.New()
	f.StartTime = time.Now()
	tr.flowTasks.Store(keyOf(f), "28")
	s.Responseheaders(f) // no auth headers
	f.Request.Header.Add("Cookie", "theme=demo")
	f.Response.StatusCode = 0
	tr.flowTasks.Store(keyOf(f), "28")
	s.Responseheaders(f)
	if len(observed) != 2 || observed[1].Status != 0 || observed[1].TaskID != "28" || !observed[1].HasCookie || observed[1].HasAuthorization || observed[1].EventID == o.EventID {
		t.Fatal("unattributed, duplicate or manufactured status observation")
	}
	tr.SetProtectedObserver(nil)
	tr.flowTasks.Store(keyOf(f), "28")
	s.Responseheaders(f)
	if len(observed) != 2 {
		t.Fatal("detached observer was called")
	}
}

func TestProtectedNoRawPersistenceOrAlternateIngress(t *testing.T) {
	dir := t.TempDir()
	tr := protectedTraffic(t, dir)
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrProtectedMode) {
			t.Fatalf("want protected mode refusal, got %v", err)
		}
	}
	tr.SetRewriteRules(&rewrite.Set{})
	tr.SetTamperHooks(&HookSet{})
	if tr.RewriteRules() != nil || tr.TamperHooks() != nil {
		t.Fatal("accepted rewrite rules or hooks")
	}
	data := bytes.Repeat([]byte("synthetic-marker"), 128<<10)
	f := newFlow("fixture.invalid", "GET", "/test?token=synthetic-marker", data, data)
	f.Request.Header.Set("Cookie", "theme=demo")
	f.Response.Header.Set("Content-Encoding", "gzip")
	tr.recordViews(flowRequestView(f.Request), flowResponseView(f.Response), []rewrite.TraceLine{{After: data}}, "42")
	s := tr.proxy.Addons[0].(*sink)
	s.SSEStart(f)
	s.SSEEnd(f)
	s.WebSocketStart(f)
	s.WebSocketEnd(f)
	check(tr.RecordExternal(ExternalExchange{URL: "%synthetic-marker"}))
	_, err := tr.ImportHAR(data, HARImportOptions{})
	check(err)
	_, _, err = tr.ExportHAR(PageQuery{}, HARExportOptions{})
	check(err)
	_, err = tr.RecordRawTCPStream(RawTCPCapture{C2SData: data}, 2)
	check(err)
	_, err = tr.RecordRawUDPDatagram(RawUDPCapture{Payload: data}, 2)
	check(err)
	_, err = tr.StartSOCKS5(SOCKS5Config{})
	check(err)
	_, err = tr.StartTransparentTCP(TransparentTCPConfig{})
	check(err)
	_, err = tr.Replay(context.Background(), ReplayRequest{})
	check(err)
	for _, table := range []string{"exchanges", "exchange_bodies", "exchange_rewrites", "stream_messages", "blob_refs", "raw_tcp_streams", "raw_udp_datagrams"} {
		if n := countRows(t, tr, table); n != 0 {
			t.Fatalf("%s had %d rows", table, n)
		}
	}
	for _, sub := range []string{"_index", "_blobs"} {
		if _, err := os.Stat(filepath.Join(dir, sub)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected on-disk %s, stat error %v", sub, err)
		}
	}
}

func TestProtectedLegacyCaptureRemainsQuarantined(t *testing.T) {
	dir := t.TempDir()
	normal, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if normal.ProtectedMode() {
		t.Fatal("ordinary recorder started protected")
	}
	normal.record(newFlow("fixture.invalid", "GET", "/legacy", nil, []byte("legacy-marker")))
	id := onlyExchangeID(t, normal)
	if err := normal.Close(); err != nil {
		t.Fatal(err)
	}
	tr := protectedTraffic(t, dir)
	if total, err := tr.Count(); err != nil || total != 0 {
		t.Fatalf("read legacy rows: %v count=%d", err, total)
	}
	if _, _, err := tr.Get(id); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("raw read not denied")
	}
	if _, _, err := tr.BlobRange(strings.Repeat("a", 64), 0, 8); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("blob read not denied")
	}
	if err := tr.ReadEvidence(context.Background(), []string{id}, func(EvidenceExchange) error { t.Fatal("published evidence"); return nil }); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("evidence access not denied")
	}
	hosts := []string{"fixture.invalid"}
	dst := t.TempDir()
	if _, err := tr.ExportHosts(hosts, dst); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("archive export not denied")
	}
	if _, err := tr.ImportArchive(dst); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("archive import not denied")
	}
	if _, err := tr.StageDeleteHostsExactForArchive(hosts, 1, 1); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("archive staging not denied")
	}
	if _, err := tr.DeleteHostsExact(hosts); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("host deletion not denied")
	}
	if _, _, err := tr.DeleteAll(); !errors.Is(err, ErrProtectedMode) {
		t.Fatal("legacy deletion not denied")
	}
	reopened, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	_, response, err := reopened.Get(id)
	if err != nil || !strings.Contains(response, "legacy-marker") {
		t.Fatal("quarantined record was modified")
	}
}

// Exercise the process logger in a fresh process, before any private listener
// can have installed its own guard. No listener or external request is needed.
func TestProxyLogPrivacy(t *testing.T) {
	const flag = "ARTEX_TEST_PROXY_LOG_PRIVACY"
	if os.Getenv(flag) == "1" {
		tr, err := Open(t.TempDir(), "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Close()
		const raw = "https://example.invalid/private-marker?token=query-marker&key=key-marker&sugkey=extra-marker&other=unknown-marker"
		logger := mproxy.NewInstanceLogger(":0", "instance-marker")
		logger.Error(&url.Error{Op: "Get", URL: raw, Err: context.Canceled})
		logger.Warn(&url.Error{Op: "Get", URL: raw, Err: context.DeadlineExceeded})
		logrus.WithField("component", "unrelated-component").Info("unrelated-event")

		// Force failures at the three application logging sites without
		// storing the test URL or contacting its host.
		if err := tr.db.Close(); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		tr.recordViews(requestView{url: u, method: "GET"}, responseView{status: 200}, nil, "")
		if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: raw}); err == nil {
			t.Fatal("expected the closed store to reject the record")
		}
		f := newFlow("example.invalid", "GET", "/", nil, nil)
		f.Request.URL = u
		(&sink{t: tr}).startStream(f, "sse")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProxyLogPrivacy$")
	cmd.Env = append(os.Environ(), flag+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("logging fixture failed: %v", err)
	}
	output := string(out)
	for _, marker := range []string{"private-marker", "query-marker", "key-marker", "extra-marker", "unknown-marker", "instance-marker"} {
		if strings.Contains(output, marker) {
			t.Errorf("proxy log exposed %q", marker)
		}
	}
	for _, diagnostic := range []string{"level=error", "level=warning", "context_canceled", "deadline_exceeded",
		"failed to record exchange", "failed to ingest external exchange", "failed to record stream",
		"unrelated-event", "unrelated-component"} {
		if !strings.Contains(output, diagnostic) {
			t.Errorf("expected diagnostic %q is missing", diagnostic)
		}
	}
}

func TestProxyLogReasonNeverUsesErrorText(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{context.Canceled, "context_canceled"},
		{context.DeadlineExceeded, "deadline_exceeded"},
		{errors.New("nested-marker"), "*url.Error"},
	} {
		err := &url.Error{Op: "Get", URL: "https://example.invalid/?q=query-marker", Err: tc.cause}
		if reason := trafficLogReason(err); reason != tc.want {
			t.Error("unexpected error category")
		}
	}
}

func TestExternalValidationErrorsOmitRequestValues(t *testing.T) {
	for _, exchange := range []ExternalExchange{
		{URL: "https://invalid%zz/?key=query-marker", Method: "GET"},
		{URL: "https://example.invalid/?key=query-marker"},
		{URL: "https://example.invalid/", Method: "invalid method-marker"},
	} {
		if err := (&Traffic{}).RecordExternal(exchange); err == nil || strings.Contains(err.Error(), "-marker") {
			t.Error("expected a validation error without request values")
		}
	}
}

func TestProtectedControlHeadersBlocked(t *testing.T) {
	tr := protectedTraffic(t, t.TempDir())
	s := tr.proxy.Addons[0].(*sink)
	for _, name := range []string{"X-ARTEX-Auth", "x-artex-auth", replayNonceHeader} {
		f := newFlow("fixture.invalid", http.MethodGet, "/", nil, nil)
		f.Request.Header[name] = []string{"demo"}
		f.ConnContext = &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{Id: uuid.New()}}
		s.Requestheaders(f)
		if f.Response == nil || f.Response.StatusCode != http.StatusBadRequest {
			t.Fatal("accepted caller-provided control header")
		}
		if ok, err := tr.admit(nil, &http.Request{Header: f.Request.Header}); ok || !errors.Is(err, ErrProtectedMode) {
			t.Fatal("admitted proxy client with control headers")
		}
	}
}

// Exercise the real listener with a loopback-only fixture. A subprocess also
// isolates the dependency's process-wide logger from ordinary proxy tests.
func TestProtectedLiveProxyPrivacy(t *testing.T) {
	const flag = "ARTEX_PROTECTED_LOG_TEST"
	if os.Getenv(flag) == "true" {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "input-marker" || r.Header.Get("Proxy-Authorization") != "" {
				t.Error("unexpected request at fixture")
			}
			w.Header().Set("Set-Cookie", "theme=demo")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, "output-marker")
		}))
		defer origin.Close()
		leg := startDirectLeg(t, map[string]string{"fixture.invalid:80": strings.TrimPrefix(origin.URL, "http://")})
		tr, _, proxyURL := startProxyWith(t, OpenProtected)
		events := make(chan ProtectedObservation, 2)
		tr.SetProtectedObserver(func(o ProtectedObservation) { events <- o })
		u, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(CaptureMarkerUser, strconv.Itoa(leg.port())+":"+tr.CaptureToken()+":42")
		client := proxyClient(t, tr, u.String())
		client.Timeout = 5 * time.Second
		defer client.CloseIdleConnections()
		resp, err := client.Post("http://fixture.invalid/path?value=query-marker", "text/plain", strings.NewReader("input-marker"))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusAccepted || string(body) != "output-marker" {
			t.Fatal("response not preserved")
		}
		if len(events) != 1 {
			t.Fatalf("event count = %d", len(events))
		}
		event := <-events
		if event.HasCookie || !event.SetsCookie || event.HasAuthorization || event.TaskID != "42" || event.Status != http.StatusAccepted {
			t.Fatal("incorrect observation")
		}
		if countRows(t, tr, "exchanges") != 0 {
			t.Fatal("raw exchange persisted")
		}
		mproxy.NewInstanceLogger(":0", "instance-marker").Error("url-marker")
		logrus.Info("other-logger-marker")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProtectedLiveProxyPrivacy$")
	cmd.Env = append(os.Environ(), flag+"=true")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("protected proxy subprocess failed: %v, %s", err, out)
	}
	text := string(out)
	for _, marker := range []string{"query-marker", "input-marker", "output-marker", "instance-marker", "url-marker"} {
		if strings.Contains(text, marker) {
			t.Errorf("protected log contains %q", marker)
		}
	}
	if !strings.Contains(text, "protected proxy event") || !strings.Contains(text, "other-logger-marker") {
		t.Fatalf("unexpected log output: %s", text)
	}
}
