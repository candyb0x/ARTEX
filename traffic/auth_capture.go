package traffic

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// AuthTraffic is one completed exchange offered to the live vault extractor.
// It is only produced for origins the allow callback accepts, and never enters
// the traffic index, logs or error strings.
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

// AuthObserver receives allowlisted exchanges from the normal recording proxy.
// The allow callback runs before any header is copied; a refusal leaves the
// exchange completely untouched by the vault pipeline. When RedactHeaders is
// set, matching header names are scrubbed alongside standard auth headers before
// the exchange is written to the traffic store.
type AuthObserver struct {
	Allow         func(*url.URL) bool
	Capture       func(AuthTraffic)
	RedactHeaders func(*url.URL) []string
}

// SetAuthObserver installs (or detaches, with nil) the live credential
// observer. It is ignored by protected-mode proxies. Attaching a live vault
// observer permanently switches this recorder into metadata-only mode so raw
// paths, query strings, headers and bodies never touch SQLite, blobs or FTS;
// detaching the observer never turns raw recording back on.
func (t *Traffic) SetAuthObserver(o *AuthObserver) {
	if o == nil || o.Allow == nil || o.Capture == nil {
		t.authObserver.Store(nil)
		return
	}
	t.metadataOnly.Store(true)
	t.authObserver.Store(o)
}

// Reduce before serialization. This policy does not consult the capture
// allowlist, the database or any user-controlled callback. Unknown headers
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

func (s *sink) captureAuth(f *mproxy.Flow) {
	if s == nil || s.t == nil || s.t.ProtectedMode() || f == nil || f.Request == nil || f.Response == nil || f.Request.URL == nil {
		return
	}
	o := s.t.authObserver.Load()
	if o == nil || !o.Allow(f.Request.URL) {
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
	flowID := ""
	if f.Id != uuid.Nil {
		flowID = f.Id.String()
	}
	u := *f.Request.URL
	o.Capture(AuthTraffic{
		FlowID: flowID, TaskID: s.t.peekFlowTaskID(f), ObservedAt: at.UTC(), Method: f.Request.Method,
		URL: &u, RequestHeader: req, ResponseStatus: f.Response.StatusCode, ResponseHeader: resp,
	})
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
