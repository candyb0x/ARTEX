package traffic

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/sirupsen/logrus"
)

// ErrProtectedMode is deliberately constant. A rejected import, replay or
// export may include secrets even in the URL, host, or identifier.
var ErrProtectedMode = errors.New("raw traffic is unavailable in protected mode")

// ProtectedObservation is the entire information released by the protected
// recorder. It carries no request URL, header name/value, body or secret hash.
// TaskID is capture-chain attribution only, never authorization. Header
// presence and HTTP status do not establish the existence of a valid session.
type ProtectedObservation struct {
	TaskID, EventID             string
	ObservedAt                  time.Time
	Status                      int
	HasCookie, HasAuthorization bool // Requests only.
	SetsCookie                  bool // Response only.
}

// ProtectedMode reports a fixed startup property. A protected proxy never
// downgrades to recording even when its observer is detached.
func (t *Traffic) ProtectedMode() bool { return t != nil && t.protected }

// A regular proxy request can never select a managed session or request bypass.
func hasProtectedControlHeader(h http.Header) bool {
	for name := range h {
		if strings.EqualFold(name, "X-ARTEX-Auth") || strings.EqualFold(name, replayNonceHeader) {
			return true
		}
	}
	return false
}

// SetProtectedObserver installs a metadata-only observer. The callback runs
// outside the traffic write lock and must enqueue without blocking. Passing
// nil detaches it. It is never invoked on a normal recorder.
func (t *Traffic) SetProtectedObserver(observer func(ProtectedObservation)) {
	if observer == nil {
		t.observer.Store(nil)
		return
	}
	t.observer.Store(&observer)
}

// Responseheaders is the only observation point. In protected mode the
// library streams bodies without exposing them to the recording pipeline.
func (s *sink) Responseheaders(f *mproxy.Flow) {
	if !s.t.ProtectedMode() || f == nil {
		return
	}
	taskID := s.t.takeFlowTaskID(f)
	fn := s.t.observer.Load()
	if fn == nil || f.Request == nil || f.Response == nil || s.t.stopping() {
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != taskID {
		return
	}
	var observed ProtectedObservation
	for name, values := range f.Request.Header {
		if !nonblankField(values) {
			continue
		}
		switch {
		case strings.EqualFold(name, "Cookie"):
			observed.HasCookie = true
		case strings.EqualFold(name, "Authorization"):
			observed.HasAuthorization = true
		}
	}
	for name, values := range f.Response.Header {
		if strings.EqualFold(name, "Set-Cookie") && nonblankField(values) {
			observed.SetsCookie = true
		}
	}
	if !observed.HasCookie && !observed.HasAuthorization && !observed.SetsCookie {
		return
	}
	// go-mitmproxy's newFlow assigns both values before receiving any
	// response. Use this UUID for idempotency, and the original request
	// time so an old in-flight request cannot enter a new consent window.
	if f.Id == uuid.Nil || f.StartTime.IsZero() {
		return
	}
	observed.EventID = f.Id.String()
	observed.TaskID = taskID
	observed.ObservedAt = f.StartTime.UTC()
	if status := f.Response.StatusCode; status >= 100 && status <= 599 {
		observed.Status = status
	}
	(*fn)(observed)
}

// Do not retain any value, fingerprint or reference into the source headers.
func nonblankField(values []string) bool {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// go-mitmproxy v1.9.5 writes transport errors and full request URLs directly
// to the process logrus logger, outside the recorder's callbacks. It has no
// per-proxy logger option. Install once before constructing any proxy.
// Keep protecting the dependency after listener shutdown because hijacked
// connections can still log. Leave unrelated components' logs and logger
// configuration alone.
var installProxyLogGuard = sync.OnceFunc(func() {
	logrus.AddHook(proxyLogGuard{})
})

type proxyLogGuard struct{}

func (proxyLogGuard) Levels() []logrus.Level { return logrus.AllLevels }

func (proxyLogGuard) Fire(entry *logrus.Entry) error {
	var pcs [32]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		if strings.HasPrefix(frame.Function, "github.com/lqqyt2423/go-mitmproxy/") {
			// The dependency has already formatted the error (including its
			// URL). Preserve severity, code location and fixed reason codes only.
			fields := logrus.Fields{"component": frame.Function}
			msg := strings.TrimSpace(entry.Message)
			switch {
			case strings.HasSuffix(msg, context.Canceled.Error()):
				fields["reason"] = "context_canceled"
			case strings.HasSuffix(msg, context.DeadlineExceeded.Error()):
				fields["reason"] = "deadline_exceeded"
			}
			entry.Message = "protected proxy event"
			entry.Data = fields
			break
		}
		if !more {
			break
		}
	}
	return nil
}
