package traffic

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	listenerStopped  int32 = 0
	listenerStarting int32 = 1
	listenerActive   int32 = 2
	listenerFailed   int32 = 3
)

// listenerProbeAddon answers only this instance's randomized probe path. A
// different process occupying the same address cannot produce the nonce, so
// a successful probe proves this proxy instance is actually serving.
type listenerProbeAddon struct {
	mproxy.BaseAddon
	t *Traffic
}

func (a *listenerProbeAddon) AccessProxyServer(req *http.Request, res http.ResponseWriter) {
	if a == nil || a.t == nil || req == nil || req.URL == nil {
		return
	}
	if req.URL.Path != "/__artex_proxy_probe/"+a.t.probeNonce {
		return
	}
	res.Header().Set("X-Artex-Proxy-Probe", a.t.probeNonce)
	res.Header().Set("Content-Type", "text/plain")
	res.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(res, a.t.probeNonce)
}

var (
	trafficProxyStart = func(p *mproxy.Proxy) error { return p.Start() }
	trafficProbe      = func(t *Traffic, ctx context.Context, gen uint64) bool { return t.probeListening(ctx, gen) }
)

func listenerDialAddress(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func (t *Traffic) probeListening(ctx context.Context, gen uint64) bool {
	if t == nil || t.probeNonce == "" {
		return false
	}
	addr := listenerDialAddress(t.addr)
	for {
		if t.lifecycle.Load() != gen || ctx.Err() != nil {
			return false
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = fmt.Fprintf(conn, "GET /__artex_proxy_probe/%s HTTP/1.1\r\nHost: artex-probe.invalid\r\nConnection: close\r\n\r\n", t.probeNonce)
			raw, _ := io.ReadAll(io.LimitReader(conn, 4096))
			_ = conn.Close()
			if strings.Contains(string(raw), t.probeNonce) {
				if t.lifecycle.Load() == gen {
					t.listenerState.Store(listenerActive)
					return true
				}
				return false
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// ListenerState reports the confirmed lifecycle phase of this proxy listener.
func (t *Traffic) ListenerState() string {
	if t == nil {
		return "missing"
	}
	switch t.listenerState.Load() {
	case listenerStarting:
		return "starting"
	case listenerActive:
		return "listening"
	case listenerFailed:
		return "failed"
	default:
		return "stopped"
	}
}
