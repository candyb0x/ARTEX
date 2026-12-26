package traffic

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	authTapQueueSize = 512
	authTapWorkers   = 2
)

// AuthTraffic is one completed exchange tapped onto the parallel auth-vault
// capture pipeline. It is snapshotted without blocking the traffic monitoring
// or response delivery path and never enters the traffic index, logs or errors.
type AuthTraffic struct {
	FlowID         string
	TaskID         string
	ObservedAt     time.Time
	Method         string
	URL            *url.URL
	RequestHeader  http.Header
	ResponseStatus int
	ResponseHeader http.Header // Set-Cookie, Location and Content-Type only
}

// AuthObserver receives exchanges on the parallel auth-capture sidechain.
// Allow (optional) and Capture both execute exclusively on background tap
// workers — never inline on the proxy forwarding or traffic-recording chain.
// OnDrop (optional) is invoked non-blockingly when the tap queue is full.
type AuthObserver struct {
	Allow         func(*url.URL) bool
	Capture       func(AuthTraffic)
	RedactHeaders func(*url.URL) []string
	OnDrop        func()
}

type authTapPipeline struct {
	observer AuthObserver
	ch       chan AuthTraffic
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func newAuthTapPipeline(o AuthObserver) *authTapPipeline {
	p := &authTapPipeline{
		observer: o,
		ch:       make(chan AuthTraffic, authTapQueueSize),
		stopCh:   make(chan struct{}),
	}
	for i := 0; i < authTapWorkers; i++ {
		p.wg.Add(1)
		go p.run()
	}
	return p
}

func (p *authTapPipeline) enqueue(ev AuthTraffic) {
	select {
	case p.ch <- ev:
	default:
		if p.observer.OnDrop != nil {
			p.observer.OnDrop()
		}
	}
}

func (p *authTapPipeline) run() {
	defer p.wg.Done()
	for {
		select {
		case <-p.stopCh:
			return
		case ev := <-p.ch:
			if p.observer.Allow != nil && !p.observer.Allow(ev.URL) {
				continue
			}
			if p.observer.Capture != nil {
				p.observer.Capture(ev)
			}
		}
	}
}

func (p *authTapPipeline) stop() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() { close(p.stopCh) })
	p.wg.Wait()
}

// SetAuthObserver installs (or detaches, with nil) the parallel live
// credential tap pipeline. It is ignored by protected-mode proxies and does
// not alter or block the primary traffic-monitoring recorder.
func (t *Traffic) SetAuthObserver(o *AuthObserver) {
	if t == nil {
		return
	}
	t.authTapMu.Lock()
	defer t.authTapMu.Unlock()
	prev := t.authTap.Swap(nil)
	if prev != nil {
		prev.stop()
	}
	if o == nil || o.Capture == nil || t.ProtectedMode() {
		return
	}
	t.authTap.Store(newAuthTapPipeline(*o))
}

// authTapAddon is registered on the MITM proxy independently of sink so
// credential tapping runs as a parallel sidechain without inserting filtering,
// parsing or storage work serially into the traffic-monitoring chain.
type authTapAddon struct {
	mproxy.BaseAddon
	t *Traffic
}

func (a *authTapAddon) Response(f *mproxy.Flow) {
	if a == nil || a.t == nil || a.t.ProtectedMode() || f == nil || f.Request == nil || f.Response == nil || f.Request.URL == nil {
		return
	}
	pipe := a.t.authTap.Load()
	if pipe == nil {
		return
	}
	req := cloneHeaderValues(f.Request.Header)
	req.Del("Proxy-Authorization")
	var resp http.Header
	for name, values := range f.Response.Header {
		if strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "Location") || strings.EqualFold(name, "Content-Type") {
			if resp == nil {
				resp = http.Header{}
			}
			resp[name] = append([]string(nil), values...)
		}
	}
	if resp == nil {
		resp = http.Header{}
	}
	at := f.StartTime
	if at.IsZero() {
		at = time.Now()
	}
	flowID := a.t.takeFlowExchangeID(f)
	if flowID == "" && f.Id != uuid.Nil {
		flowID = f.Id.String()
	}
	u := *f.Request.URL
	pipe.enqueue(AuthTraffic{
		FlowID: flowID, TaskID: a.t.peekFlowTaskID(f), ObservedAt: at.UTC(), Method: f.Request.Method,
		URL: &u, RequestHeader: req, ResponseStatus: f.Response.StatusCode, ResponseHeader: resp,
	})
}

// Reduce before serialization. This policy does not consult the capture
// denylist, the database or any user-controlled callback. Unknown headers
// and free-form payloads cannot become fallbacks on a policy lookup error.
func metadataViews(rq requestView, rs responseView) (requestView, responseView) {
	out := requestView{method: metadataMethod(rq.method), proto: "HTTP/1.1"}
	if rq.url != nil {
		out.url = metadataURL(rq.url)
	}
	out.header = metadataHeaders(rq.header)
	return out, responseView{status: rs.status, header: metadataHeaders(rs.header)}
}

func metadataURL(u *url.URL) *url.URL {
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "ws", "wss":
	default:
		scheme = "https"
	}
	return &url.URL{Scheme: scheme, Host: u.Host, Path: "/"}
}

func metadataMethod(m string) string {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
		return m
	}
	return "OTHER"
}

func metadataHeaders(h http.Header) http.Header {
	out := make(http.Header)
	for k := range h {
		switch name := http.CanonicalHeaderKey(k); name {
		case "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "Proxy-Authenticate":
			out.Set(name, "[REDACTED]")
		}
	}
	return out
}

func cloneHeaderValues(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vv := range h {
		out[k] = append([]string(nil), vv...)
	}
	return out
}

// peekFlowTaskID reads the capture-chain attribution without consuming it.
func (t *Traffic) peekFlowTaskID(f *mproxy.Flow) string {
	if f != nil {
		if v, ok := t.flowTasks.Load(keyOf(f)); ok {
			return v.(string)
		}
	}
	return t.taskIDForConn(flowClientConn(f))
}

// takeFlowExchangeID returns and clears the exchange ID recorded for f when
// the primary traffic monitor persisted it.
func (t *Traffic) takeFlowExchangeID(f *mproxy.Flow) string {
	if f != nil && f.Id != uuid.Nil {
		if v, ok := t.flowExchangeIDs.LoadAndDelete(keyOf(f)); ok {
			return v.(string)
		}
	}
	return ""
}
