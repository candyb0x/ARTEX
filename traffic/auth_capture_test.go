package traffic

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func freeTapAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitTapListening(t *testing.T, tr *Traffic) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !tr.Listening() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !tr.Listening() {
		t.Fatal("proxy did not start listening")
	}
}

func TestAuthTapRunsInParallelWithoutBlockingTrafficMonitor(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "resp-cookie-val", Path: "/", HttpOnly: true})
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"hello":"world"}`)
	}))
	defer target.Close()

	tr, err := Open(t.TempDir(), freeTapAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	defer tr.Close()
	waitTapListening(t, tr)

	// Gate simulates a slow/blocking auth filter on the parallel capture branch.
	// The primary proxy response AND traffic monitor must complete BEFORE this
	// gate is released.
	filterStarted := make(chan struct{}, 4)
	releaseFilter := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFilter) }) }
	defer release()
	captured := make(chan AuthTraffic, 4)

	tr.SetAuthObserver(&AuthObserver{
		Allow: func(u *url.URL) bool {
			select {
			case filterStarted <- struct{}{}:
			default:
			}
			<-releaseFilter
			return true
		},
		Capture: func(ev AuthTraffic) {
			captured <- ev
		},
	})

	// Primary traffic store must NOT be degraded into metadata-only mode.
	if tr.metadataOnly.Load() {
		t.Fatal("SetAuthObserver degraded primary traffic recorder into metadata-only mode")
	}

	proxyURL, err := url.Parse(tr.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequest("GET", target.URL+"/api/profile?tab=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", "sid=req-cookie-val")
	req.Header.Set("Authorization", "Bearer req-token-123")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request blocked or failed while auth filter was gated: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"hello":"world"`) {
		t.Fatalf("unexpected response: status=%d body=%s", resp.StatusCode, string(body))
	}

	// Verify the primary traffic monitor already recorded the full exchange
	// BEFORE the parallel auth filter gate was released.
	tu, _ := url.Parse(target.URL)
	recs, err := tr.Search(tu.Hostname(), 0, 10)
	if err != nil {
		t.Fatalf("traffic search failed: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 recorded exchange in primary monitor while auth tap is blocked, got %d", len(recs))
	}
	reqRaw, respRaw, err := tr.Get(recs[0].ID)
	if err != nil {
		t.Fatalf("traffic get failed: %v", err)
	}
	if !strings.Contains(reqRaw, "/api/profile?tab=1") || !strings.Contains(respRaw, `"hello":"world"`) {
		t.Fatalf("primary traffic monitor lost full exchange detail: req=%s resp=%s", reqRaw, respRaw)
	}

	// Confirm the parallel worker picked up the exchange asynchronously, and
	// delivers it to Capture once the gate opens.
	select {
	case <-filterStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("parallel auth tap worker never started")
	}
	select {
	case <-captured:
		t.Fatal("Capture ran before Allow gate opened")
	default:
	}

	release()

	select {
	case ev := <-captured:
		if ev.FlowID != recs[0].ID {
			t.Fatalf("parallel tap FlowID=%q does not match recorded exchange ID=%q", ev.FlowID, recs[0].ID)
		}
		if _, _, err := tr.Get(ev.FlowID); err != nil {
			t.Fatalf("tapped FlowID %q not found in traffic store: %v", ev.FlowID, err)
		}
		if ev.RequestHeader.Get("Cookie") != "sid=req-cookie-val" {
			t.Fatalf("missing request Cookie in tapped exchange: %+v", ev.RequestHeader)
		}
		if ev.RequestHeader.Get("Authorization") != "Bearer req-token-123" {
			t.Fatalf("missing request Authorization in tapped exchange: %+v", ev.RequestHeader)
		}
		if len(ev.ResponseHeader.Values("Set-Cookie")) == 0 {
			t.Fatalf("missing response Set-Cookie in tapped exchange: %+v", ev.ResponseHeader)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for parallel auth tap delivery")
	}
}

func TestAuthTapQueueFullDropsWithoutBlocking(t *testing.T) {
	var dropped atomic.Int64
	gate := make(chan struct{})
	pipe := newAuthTapPipeline(AuthObserver{
		Allow: func(*url.URL) bool {
			<-gate
			return true
		},
		Capture: func(AuthTraffic) {},
		OnDrop: func() {
			dropped.Add(1)
		},
	})
	defer func() {
		close(gate)
		pipe.stop()
	}()

	u, _ := url.Parse("https://example.test/api")
	for i := 0; i < authTapQueueSize+64; i++ {
		pipe.enqueue(AuthTraffic{URL: u, Method: "GET", ResponseStatus: 200})
	}
	if dropped.Load() == 0 {
		t.Fatal("expected non-blocking drops when parallel tap queue is full")
	}
}
