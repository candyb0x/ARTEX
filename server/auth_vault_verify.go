package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/Autumn-27/artex/internal/managementnet"
	"github.com/Autumn-27/artex/sandbox"
)

// vaultRootCAs lets loopback tests trust their ephemeral HTTPS certificate
// without disabling verification in production. ARTEX_AUTH_VAULT_CA_FILE can
// supply an operator CA bundle for private test environments.
var vaultRootCAs atomic.Pointer[x509.CertPool]

// vaultAllowLocalForTest permits loopback targets only in explicit test
// fixtures; production must approve them through an IP/CIDR task scope.
var vaultAllowLocalForTest atomic.Bool

type vaultHTTPState struct {
	mu       sync.Mutex
	client   *http.Client
	pool     *x509.CertPool
	proxy    *url.URL
	proxyBad bool
}

type vaultDialContextKey struct{}

type vaultDialSnapshot struct {
	taskID int64
	addrs  []netip.Addr
}

func withVaultDial(ctx context.Context, taskID int64, addrs []netip.Addr) context.Context {
	return context.WithValue(ctx, vaultDialContextKey{}, vaultDialSnapshot{taskID: taskID, addrs: addrs})
}

func vaultDialSnapshotFrom(ctx context.Context) (vaultDialSnapshot, bool) {
	d, ok := ctx.Value(vaultDialContextKey{}).(vaultDialSnapshot)
	return d, ok
}

func vaultTLSConfig() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if pool := vaultRootCAs.Load(); pool != nil {
		cfg.RootCAs = pool
		return cfg
	}
	if path := strings.TrimSpace(os.Getenv("ARTEX_AUTH_VAULT_CA_FILE")); path != "" {
		if pem, err := os.ReadFile(path); err == nil {
			pool, perr := x509.SystemCertPool()
			if perr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				cfg.RootCAs = pool
			}
		}
	}
	return cfg
}

// httpClient returns the service's shared client. Timeouts are applied per
// request through the request context, so one client can serve both 5s
// verification and 10s managed calls without leaking idle connections.
func (v *vaultService) setUpstreamProxy(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		v.upstream.Store(nil)
		v.upstreamBad.Store(false)
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		v.upstream.Store(nil)
		v.upstreamBad.Store(true)
		return
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		v.upstream.Store(nil)
		v.upstreamBad.Store(true)
		return
	}
	v.upstream.Store(u)
	v.upstreamBad.Store(false)
}

func (v *vaultService) upstreamError() error {
	if v.upstreamBad.Load() {
		return errors.New("invalid upstream proxy configuration")
	}
	return nil
}

func (v *vaultService) httpClient() *http.Client {
	v.httpState.mu.Lock()
	defer v.httpState.mu.Unlock()
	poolNow := vaultRootCAs.Load()
	if v.httpState.client != nil && v.httpState.pool == poolNow && v.httpState.proxy == v.upstream.Load() && v.httpState.proxyBad == v.upstreamBad.Load() {
		return v.httpState.client
	}
	if v.httpState.client != nil {
		if tr, ok := v.httpState.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
	var proxy func(*http.Request) (*url.URL, error)
	if v.upstreamBad.Load() {
		proxy = func(*http.Request) (*url.URL, error) {
			return nil, errors.New("invalid upstream proxy configuration")
		}
	} else if upstream := v.upstream.Load(); upstream != nil {
		proxy = http.ProxyURL(upstream)
	}
	tr := &http.Transport{
		Proxy:                 proxy, // operator-configured global egress proxy, else direct
		TLSClientConfig:       vaultTLSConfig(),
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: time.Second,
		DialContext:           v.dialTarget,
	}
	v.httpState.client = &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never follow redirects: a cross-origin hop must not receive creds.
			return http.ErrUseLastResponse
		},
	}
	v.httpState.pool = poolNow
	v.httpState.proxy = v.upstream.Load()
	v.httpState.proxyBad = v.upstreamBad.Load()
	return v.httpState.client
}

type vaultDialPolicy struct {
	taskID int64
	global bool
	owner  int64
	origin string
	host   string
}

// resolveTarget resolves host once and validates every returned address. The
// returned addresses are pinned into the request context so the dialer never
// resolves again (DNS rebinding cannot swap the target).
func (v *vaultService) resolveTarget(ctx context.Context, taskID int64, host string) ([]netip.Addr, error) {
	return v.resolveTargetScoped(ctx, vaultDialPolicy{taskID: taskID, global: taskID == 0}, host)
}

func (v *vaultService) resolveTargetScoped(ctx context.Context, policy vaultDialPolicy, host string) ([]netip.Addr, error) {
	if err := v.upstreamError(); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ip = ip.Unmap()
		if err := v.checkDialIPScoped(ctx, policy, ip); err != nil {
			return nil, err
		}
		return []netip.Addr{ip}, nil
	}
	// A valid global upstream proxy resolves domain names itself. Only literal
	// IP targets are checked here; name rules (task_scope, block lists) still
	// apply to the domain so proxy-only internal/VPN names work. If the local
	// resolver happens to know the name, its addresses are passed to the block
	// rules (but not used to reject proxy-only internal names).
	if v.upstream.Load() != nil {
		if resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host); err == nil {
			addrs := make([]netip.Addr, 0, len(resolved))
			for _, ip := range resolved {
				addrs = append(addrs, ip.Unmap())
			}
			return addrs, nil
		}
		return nil, nil
	}
	resolved, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(resolved) == 0 {
		return nil, errors.New("resolve failed")
	}
	addrs := make([]netip.Addr, 0, len(resolved))
	for _, ip := range resolved {
		ip = ip.Unmap()
		if err := v.checkDialIPScoped(ctx, policy, ip); err != nil {
			return nil, err
		}
		addrs = append(addrs, ip)
	}
	return addrs, nil
}

var vaultDeniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fc00::/7"), // unique local IPv6
	netip.MustParsePrefix("fe80::/10"),
}

func vaultSpecialIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range vaultDeniedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (v *vaultService) checkDialIP(ctx context.Context, taskID int64, ip netip.Addr) error {
	return v.checkDialIPScoped(ctx, vaultDialPolicy{taskID: taskID, global: taskID == 0}, ip)
}

func (v *vaultService) checkDialIPScoped(ctx context.Context, policy vaultDialPolicy, ip netip.Addr) error {
	ip = ip.Unmap()
	if managementnet.Contains(ip) {
		return errors.New("management network refused")
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return errors.New("link-local or non-unicast address refused")
	}
	// sandbox.IsNeverAllowedIP covers cloud metadata, unspecified, NAT64 and
	// other runner hard denies. It can never be opened by a task scope; only
	// loopback has the narrow test/explicit-single-address exception.
	if sandbox.IsNeverAllowedIP(ip) {
		if ip.IsLoopback() {
			if vaultAllowLocalForTest.Load() {
				return nil
			}
			ok, err := v.loopbackExplicitlyApproved(ctx, policy.taskID, ip)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
		}
		return errors.New("address is never allowed")
	}
	if vaultSpecialIP(ip) {
		ok, err := v.ipApprovedByScopes(ctx, policy.taskID, ip)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if policy.global {
			ok, err = v.originLiteralIPAllowed(ctx, policy, ip)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
		}
		return errors.New("private or local address is not approved for this task")
	}
	return nil
}

func parseScopeIP(ip netip.Addr, raw string) (bool, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false, false
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		if !prefix.Contains(ip.Unmap()) {
			return false, true
		}
		return prefix.Bits() == ip.BitLen() && prefix.Addr().Unmap() == ip.Unmap(), true
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap() == ip.Unmap(), true
	}
	return false, false
}

func (v *vaultService) ipApprovedByScopes(ctx context.Context, taskID int64, ip netip.Addr) (bool, error) {
	rows, err := v.pg.QueryContext(ctx, `SELECT COALESCE(ts.net::text,''),COALESCE(ts.value,'') FROM task_scope ts
 JOIN tasks t ON t.id=ts.task_id
 WHERE ($1=0 OR ts.task_id=$1)
   AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed','timeout')
   AND ts.approved_by_operator=true AND COALESCE(ts.expanded,false)=false
   AND ts.kind IN ('ip','cidr','ip_range')`, taskID)
	if err != nil {
		return false, err
	}
	found := false
	for rows.Next() {
		var netText, value string
		if err := rows.Scan(&netText, &value); err != nil {
			rows.Close()
			return false, err
		}
		raw := strings.TrimSpace(netText)
		if raw == "" {
			raw = strings.TrimSpace(value)
		}
		if pfx, perr := netip.ParsePrefix(raw); perr == nil && pfx.Contains(ip.Unmap()) {
			found = true
		} else if addr, aerr := netip.ParseAddr(raw); aerr == nil && addr.Unmap() == ip.Unmap() {
			found = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	if found {
		return true, nil
	}
	rows, err = v.pg.QueryContext(ctx, `SELECT e.value FROM task_scope_egress e
 JOIN task_scope ts ON ts.task_id=e.task_id AND ts.kind='company' AND ts.company_id=e.company_id
   AND ts.approved_by_operator=true AND COALESCE(ts.expanded,false)=false
 JOIN tasks t ON t.id=e.task_id
 WHERE ($1=0 OR e.task_id=$1)
   AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed','timeout')
   AND e.kind IN ('cidr','ip')`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var val string
		if err := rows.Scan(&val); err != nil {
			return false, err
		}
		if pfx, perr := netip.ParsePrefix(strings.TrimSpace(val)); perr == nil && pfx.Contains(ip.Unmap()) {
			return true, nil
		} else if addr, aerr := netip.ParseAddr(strings.TrimSpace(val)); aerr == nil && addr.Unmap() == ip.Unmap() {
			return true, nil
		}
	}
	return false, rows.Err()
}

// loopbackExplicitlyApproved allows a loopback target only when an active
// task's operator-approved scope contains that exact single address (/32 or
// /128 or bare IP); wide CIDRs such as 0.0.0.0/0 or 127.0.0.0/8 do not count.
func (v *vaultService) loopbackExplicitlyApproved(ctx context.Context, taskID int64, ip netip.Addr) (bool, error) {
	rows, err := v.pg.QueryContext(ctx, `SELECT COALESCE(ts.net::text,''),COALESCE(ts.value,'') FROM task_scope ts
 JOIN tasks t ON t.id=ts.task_id
 WHERE ($1=0 OR ts.task_id=$1)
   AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed','timeout')
   AND ts.approved_by_operator=true AND COALESCE(ts.expanded,false)=false
   AND ts.kind IN ('ip','cidr','ip_range')`, taskID)
	if err != nil {
		return false, err
	}
	for rows.Next() {
		var netText, value string
		if err := rows.Scan(&netText, &value); err != nil {
			rows.Close()
			return false, err
		}
		raw := strings.TrimSpace(netText)
		if raw == "" {
			raw = strings.TrimSpace(value)
		}
		if exact, ok := parseScopeIP(ip, raw); ok && exact {
			rows.Close()
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	rows.Close()
	rows, err = v.pg.QueryContext(ctx, `SELECT e.value FROM task_scope_egress e
 JOIN task_scope ts ON ts.task_id=e.task_id AND ts.kind='company' AND ts.company_id=e.company_id
   AND ts.approved_by_operator=true AND COALESCE(ts.expanded,false)=false
 JOIN tasks t ON t.id=e.task_id
 WHERE ($1=0 OR e.task_id=$1)
   AND t.deleted_at IS NULL AND t.archived_at IS NULL AND t.status NOT IN ('done','failed','timeout')
   AND e.kind IN ('cidr','ip')`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var val string
		if err := rows.Scan(&val); err != nil {
			return false, err
		}
		if exact, ok := parseScopeIP(ip, val); ok && exact {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (v *vaultService) originLiteralIPAllowed(ctx context.Context, policy vaultDialPolicy, ip netip.Addr) (bool, error) {
	if policy.owner <= 0 || policy.host == "" || !v.isAdmin(policy.owner) {
		return false, nil
	}
	target, err := netip.ParseAddr(strings.Trim(policy.host, "[]"))
	if err != nil || target.Unmap() != ip.Unmap() {
		// A domain resolved to this IP is never eligible for the literal-IP
		// source exemption (DNS rebinding across origins).
		return false, nil
	}
	rows, err := v.pg.QueryContext(ctx, `SELECT o.host,o.origin,o.host_only FROM auth_vault_origins o
 JOIN users u ON u.id=o.owner_user_id
 WHERE o.owner_user_id=$1 AND u.disabled_at IS NULL
   AND ((o.host_only=true AND o.host=$2) OR (o.host_only=false AND o.origin=$3))`,
		policy.owner, policy.host, policy.origin)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var host, origin string
		var hostOnly bool
		if err := rows.Scan(&host, &origin, &hostOnly); err != nil {
			return false, err
		}
		if a, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil && a.Unmap() == ip.Unmap() {
			return true, nil
		}
		if u, perr := url.Parse(origin); perr == nil {
			if a, aerr := netip.ParseAddr(u.Hostname()); aerr == nil && a.Unmap() == ip.Unmap() {
				return true, nil
			}
		}
	}
	return false, rows.Err()
}

func (v *vaultService) dialTarget(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if v.upstream.Load() != nil {
		// addr is the operator-configured proxy endpoint. The target itself was
		// resolved and pinned before the request; the proxy chooses its address.
		var addrs []netip.Addr
		if ip, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
			addrs = []netip.Addr{ip.Unmap()}
		} else {
			resolved, lerr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lerr != nil || len(resolved) == 0 {
				return nil, errors.New("proxy resolve failed")
			}
			addrs = resolved
		}
		var last error
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		for _, ip := range addrs {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if derr == nil {
				return conn, nil
			}
			last = derr
		}
		return nil, last
	}
	snap, ok := vaultDialSnapshotFrom(ctx)
	var addrs []netip.Addr
	if ok && len(snap.addrs) > 0 {
		addrs = snap.addrs
	} else {
		taskID := int64(0)
		if ok {
			taskID = snap.taskID
		}
		addrs, err = v.resolveTarget(ctx, taskID, host)
		if err != nil {
			return nil, err
		}
	}
	var last error
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	for _, ip := range addrs {
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		last = derr
	}
	if last == nil {
		last = errors.New("no approved address")
	}
	return nil, last
}

var (
	errVaultScopeDenied  = errors.New("credential scope denied")
	errVaultNoCredential = errors.New("credential unavailable")
)

// injectCredential builds the outbound authentication headers for exactly
// this URL. Every component must be valid for the target (origin, path,
// secure); a component outside the approved range rejects the whole request.
func injectCredential(p av.CredentialPayload, u *url.URL) (http.Header, error) {
	h := http.Header{}
	if len(p.Cookies) > 0 {
		parts := make([]string, 0, len(p.Cookies))
		for _, c := range p.Cookies {
			if !av.CookieAllowed(c, u) {
				return nil, errVaultScopeDenied
			}
			if strings.ContainsAny(c.Name, ";=\r\n ") || strings.ContainsAny(c.Value, ";\r\n") {
				return nil, errVaultScopeDenied
			}
			parts = append(parts, c.Name+"="+c.Value)
		}
		h.Set("Cookie", strings.Join(parts, "; "))
	}
	if p.Authorization != "" {
		if strings.ContainsAny(p.Authorization, "\r\n") {
			return nil, errVaultScopeDenied
		}
		h.Set("Authorization", p.Authorization)
	}
	for name, value := range p.Headers {
		if name == "" || strings.ContainsAny(name, ":\r\n") || strings.ContainsAny(value, "\r\n") {
			return nil, errVaultScopeDenied
		}
		h.Set(name, value)
	}
	if len(h) == 0 {
		return nil, errVaultNoCredential
	}
	return h, nil
}

func responseSetCookieDeletes(header http.Header, payload av.CredentialPayload, now time.Time) bool {
	if len(payload.Cookies) == 0 {
		return false
	}
	required := map[string]bool{}
	for _, c := range payload.Cookies {
		required[c.Name] = true
	}
	deleted := map[string]bool{}
	resp := &http.Response{Header: http.Header{"Set-Cookie": headerValuesFold(header, "Set-Cookie")}}
	for _, c := range resp.Cookies() {
		if c == nil || !required[c.Name] {
			continue
		}
		if c.MaxAge < 0 || (c.MaxAge == 0 && !c.Expires.IsZero() && !now.Before(c.Expires)) {
			deleted[c.Name] = true
			continue
		}
		if c.Value != "" {
			// A later Set-Cookie in the same response can rotate the cookie
			// after clearing it; the final directive wins.
			deleted[c.Name] = false
		}
	}
	for _, isDeleted := range deleted {
		if isDeleted {
			return true
		}
	}
	return false
}

func loginRedirect(status int, header http.Header) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return false
	}
	loc := strings.TrimSpace(header.Get("Location"))
	if loc == "" {
		return false
	}
	lower := strings.ToLower(loc)
	path := lower
	if u, err := url.Parse(loc); err == nil {
		path = strings.ToLower(u.Path)
	}
	for _, marker := range []string{"login", "signin", "sign-in", "sign_in", "sso", "/auth", "authenticate", "session/new"} {
		if strings.Contains(path, marker) || strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func looksSignedOut(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "false", "0", "no", "null", "none", "anonymous", "logged_out", "logout", "signed_out", "unauthenticated", "guest":
		return true
	}
	return false
}

// extractJSONPath reads a dotted path (optional "$.") from a JSON document.
// Numeric segments index arrays. Only scalar values are returned.
func extractJSONPath(data []byte, path string) (string, bool) {
	path = strings.TrimSpace(path)
	if path == "" || len(path) > 128 {
		return "", false
	}
	path = strings.TrimPrefix(path, "$.")
	path = strings.TrimPrefix(path, "$")
	if strings.HasPrefix(path, ".") {
		path = path[1:]
	}
	if path == "" {
		return "", false
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.Decode(new(any)) != io.EOF {
		return "", false
	}
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			return "", false
		}
		switch cur := v.(type) {
		case map[string]any:
			next, ok := cur[seg]
			if !ok {
				return "", false
			}
			v = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(cur) {
				return "", false
			}
			v = cur[idx]
		default:
			return "", false
		}
	}
	switch val := v.(type) {
	case string:
		return val, true
	case bool:
		return strconv.FormatBool(val), true
	case json.Number:
		return val.String(), true
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), true
	case nil:
		return "", true
	default:
		return "", false
	}
}

// precheckCredential decides whether the stored material is still within its
// own structural/time window before any network request is made.
func precheckCredential(p av.CredentialPayload, now time.Time) (blocked bool, res av.VerificationResult) {
	for _, c := range p.Cookies {
		if c.MaxAge < 0 {
			return true, av.VerificationResult{State: "invalid", Reason: "SESSION_CLEARED"}
		}
		if c.MaxAge > 0 && !p.ExtractedAt.IsZero() && !now.Before(p.ExtractedAt.Add(time.Duration(c.MaxAge)*time.Second)) {
			return true, av.VerificationResult{State: "expired", Reason: "LIFETIME_ENDED"}
		}
		if c.Expires != nil && !now.Before(*c.Expires) {
			return true, av.VerificationResult{State: "expired", Reason: "LIFETIME_ENDED"}
		}
	}
	if token, ok := av.BearerToken(p.Authorization); ok {
		info, err := av.ParseJWT(token)
		if err != nil {
			if p.AuthKind == av.AuthJWT {
				return true, av.VerificationResult{State: "invalid", Reason: "INVALID_EVIDENCE"}
			}
		} else {
			if info.Expires != nil && !now.Before(*info.Expires) {
				return true, av.VerificationResult{State: "expired", Reason: "LIFETIME_ENDED"}
			}
			if info.NotBefore != nil && now.Before(*info.NotBefore) {
				return true, av.VerificationResult{State: "unchanged", Reason: "NOT_YET_VALID"}
			}
		}
	}
	return false, av.VerificationResult{}
}

// Only a structured response can provide identity evidence. A token's own
// unverified claims and text on a public page are never proof.
func validIdentityContract(method string, status int, path, expected string, strict bool) bool {
	if method != http.MethodGet {
		return false
	}
	if strict {
		if status != http.StatusOK {
			return false
		}
	} else if status < 200 || status > 299 {
		return false
	}
	path = strings.TrimSpace(path)
	if expected != strings.TrimSpace(expected) || len(expected) > 128 {
		return false
	}
	if expected != "" && (looksSignedOut(expected) || strings.EqualFold(expected, "true")) {
		return false
	}
	if strict {
		return path != "" && path != "$" && validBodyPath(path) && expected != ""
	}
	return path != "" && path != "$" && validBodyPath(path)
}

func safeActorRef(v string) string {
	v = strings.TrimSpace(v)
	var b strings.Builder
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	runes := []rune(b.String())
	if len(runes) > 128 {
		runes = runes[:128]
	}
	return string(runes)
}

// evaluateVerification implements the verification contract's response rules.
func evaluateVerification(contract db.VaultOrigin, payload av.CredentialPayload, status int, header http.Header, body []byte, now time.Time) av.VerificationResult {
	return evaluateVerificationForEntry(contract, av.Entry{}, payload, status, header, body, now, false)
}

func evaluateVerificationForEntry(contract db.VaultOrigin, entry av.Entry, payload av.CredentialPayload, status int, header http.Header, body []byte, now time.Time, strict bool) av.VerificationResult {
	if responseSetCookieDeletes(header, payload, now) {
		return av.VerificationResult{State: "invalid", Reason: "SESSION_CLEARED"}
	}
	if status == http.StatusUnauthorized {
		return av.VerificationResult{State: "stale", Reason: "AUTHENTICATION_REQUIRED"}
	}
	if loginRedirect(status, header) {
		return av.VerificationResult{State: "stale", Reason: "LOGIN_REDIRECT"}
	}
	method := strings.ToUpper(strings.TrimSpace(contract.VerifyMethod))
	if method == "" {
		method = http.MethodGet
	}
	if !validIdentityContract(method, contract.VerifyStatus, contract.VerifyBodyPath, contract.VerifyExpected, strict) {
		return av.VerificationResult{State: "unchanged", Reason: "INCONCLUSIVE"}
	}
	if status != contract.VerifyStatus || len(body) > av.MaxVerifyBody {
		return av.VerificationResult{State: "unchanged", Reason: "INCONCLUSIVE"}
	}
	bodyPath := strings.TrimSpace(contract.VerifyBodyPath)
	expected := strings.TrimSpace(contract.VerifyExpected)
	if bodyPath != "" {
		val, ok := extractJSONPath(body, bodyPath)
		if !ok {
			return av.VerificationResult{State: "unchanged", Reason: "ASSERTION_MISSING"}
		}
		if looksSignedOut(val) || strings.EqualFold(val, "true") {
			return av.VerificationResult{State: "stale", Reason: "SIGNED_OUT"}
		}
		if expected != "" {
			if val != expected {
				return av.VerificationResult{State: "invalid", Reason: "IDENTITY_MISMATCH", IdentityMismatch: true}
			}
			return av.VerificationResult{Passed: true, State: "verified", Reason: "OK", ActorRef: expected}
		}
		// Dynamic multi-account mode: bind the extracted non-empty identity
		// to this entry; a subsequent re-verification that returns a different
		// account is treated as an identity mismatch.
		actor := safeActorRef(val)
		if actor == "" || looksSignedOut(actor) {
			return av.VerificationResult{State: "stale", Reason: "SIGNED_OUT"}
		}
		if entry.Actor != "" && actor != entry.Actor {
			return av.VerificationResult{State: "invalid", Reason: "IDENTITY_MISMATCH", IdentityMismatch: true}
		}
		return av.VerificationResult{Passed: true, State: "verified", Reason: "OK", ActorRef: actor}
	}
	return av.VerificationResult{State: "unchanged", Reason: "INCONCLUSIVE"}
}

func (v *vaultService) blockedByRules(ctx context.Context, taskID int64, host string, addrs []netip.Addr, rawURL string) (bool, error) {
	global, err := v.pg.ListAssetInterceptRules()
	if err != nil {
		return false, err
	}
	block := append([]db.AssetInterceptRule(nil), global...)
	var allow []db.AssetInterceptRule
	if taskID > 0 {
		taskBlock, taskAllow, err := v.pg.Assets().TaskInterceptRulesSplit(taskID)
		if err != nil {
			return false, err
		}
		block = append(block, taskBlock...)
		allow = taskAllow
	}
	filter := func(rules []db.AssetInterceptRule) []db.AssetInterceptRule {
		out := make([]db.AssetInterceptRule, 0, len(rules))
		for _, r := range rules {
			if r.Enabled {
				out = append(out, r)
			}
		}
		return out
	}
	ips := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		ips = append(ips, ip.String())
	}
	decision := db.EvaluateAssetGate(filter(block), filter(allow), []string{host}, ips, []string{rawURL})
	return !decision.Allowed, nil
}

// verifyWithContract sends at most one read-only request to the configured
// verification URL, never following redirects or retrying. Every resolved
// address is checked and pinned before the connection is opened.
func (v *vaultService) verifyWithContract(ctx context.Context, taskID int64, entry av.Entry, contract db.VaultOrigin, payload av.CredentialPayload, now time.Time) (av.VerificationResult, int, bool) {
	method := strings.ToUpper(strings.TrimSpace(contract.VerifyMethod))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return av.VerificationResult{State: "unchanged", Reason: "INVALID_CONTRACT"}, 0, false
	}
	target, origin, _, err := av.TargetOrigin(contract.VerifyURL)
	if err != nil {
		return av.VerificationResult{State: "unchanged", Reason: "SCOPE_DENIED"}, 0, false
	}
	if target.Scheme != "https" || target.RawQuery != "" || origin != entry.Origin || contract.Origin != entry.Origin {
		return av.VerificationResult{State: "unchanged", Reason: "SCOPE_DENIED"}, 0, false
	}
	headers, err := injectCredential(payload, target)
	if err != nil {
		return av.VerificationResult{State: "unchanged", Reason: "SCOPE_DENIED"}, 0, false
	}
	scopeTaskID := taskID
	if taskID == 0 && entry.Mode == "task_only" && entry.Source > 0 {
		scopeTaskID = entry.Source
	}
	global := taskID == 0 && !(entry.Mode == "task_only" && entry.Source > 0)
	policy := vaultDialPolicy{taskID: scopeTaskID, global: global, owner: entry.Owner, origin: entry.Origin, host: entry.Host}
	addrs, err := v.resolveTargetScoped(ctx, policy, target.Hostname())
	if err != nil {
		return av.VerificationResult{State: "unchanged", Reason: "SCOPE_DENIED"}, 0, false
	}
	blocked, err := v.blockedByRules(ctx, scopeTaskID, target.Hostname(), addrs, target.String())
	if err != nil {
		return av.VerificationResult{State: "unchanged", Reason: "POLICY_UNAVAILABLE"}, 0, false
	}
	if blocked {
		return av.VerificationResult{State: "unchanged", Reason: "SCOPE_DENIED"}, 0, false
	}
	if !validIdentityContract(method, contract.VerifyStatus, contract.VerifyBodyPath, contract.VerifyExpected, v.isStrictLive()) {
		return av.VerificationResult{State: "unchanged", Reason: "INVALID_CONTRACT"}, 0, false
	}
	reqCtx, cancel := context.WithTimeout(withVaultDial(ctx, scopeTaskID, addrs), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, target.String(), nil)
	if err != nil {
		return av.VerificationResult{State: "unchanged", Reason: "INVALID_CONTRACT"}, 0, false
	}
	for name, values := range headers {
		req.Header[name] = values
	}
	client := v.httpClient()
	resp, err := client.Do(req)
	if err != nil {
		reason := "NETWORK_ERROR"
		var nerr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &nerr) && nerr.Timeout()) {
			reason = "REQUEST_TIMEOUT"
		}
		return av.VerificationResult{State: "unchanged", Reason: reason}, 0, true
	}
	defer resp.Body.Close()
	var body []byte
	if method == http.MethodGet {
		body, err = io.ReadAll(io.LimitReader(resp.Body, av.MaxVerifyBody+1))
		if err != nil {
			return av.VerificationResult{State: "unchanged", Reason: "NETWORK_ERROR"}, resp.StatusCode, true
		}
	}
	result := evaluateVerificationForEntry(contract, entry, payload, resp.StatusCode, resp.Header, body, now, v.isStrictLive())
	return result, resp.StatusCode, true
}

func verificationLabel(res av.VerificationResult) string {
	switch {
	case res.Passed:
		return "verified"
	case res.State == "stale":
		return "stale"
	case res.State == "invalid" || res.State == "expired" || res.State == "revoked":
		return "failed"
	default:
		return "inconclusive"
	}
}

// verifyLiveEntry runs one verification against the entry's stored contract
// inside the caller's transaction (which already holds the entry/version lock).
type vaultVerifyPlan struct {
	bindingID string
	taskEpoch int64
	owner     int64
	actor     int64
	entry     av.Entry
	taskID    int64
	contract  db.VaultOrigin
	payload   av.CredentialPayload
	eventID   int64
	startedAt time.Time
	idem      *vaultIdem
	replay    []byte
}

type vaultIdem struct {
	user   int64
	key    string
	digest [32]byte
}

func newVaultIdem(user int64, key, method, path, ifMatch string, body []byte) *vaultIdem {
	sum := sha256.Sum256([]byte(method + " " + path + "\x00" + ifMatch + "\x00" + string(body)))
	return &vaultIdem{user: user, key: key, digest: sum}
}

// claimVaultIdem reserves the idempotency key in the prepare transaction. A
// matching completed request replays its stored result; a different request
// with the same key (or a still-running one) is a conflict.
func claimVaultIdem(ctx context.Context, tx *sql.Tx, idem *vaultIdem) ([]byte, error) {
	if idem == nil {
		return nil, nil
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO auth_request_log(user_id,request_id,digest) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`,
		idem.user, idem.key, idem.digest[:])
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil, nil
	}
	var prev, reply []byte
	if err := tx.QueryRowContext(ctx, `SELECT digest,result FROM auth_request_log WHERE user_id=$1 AND request_id=$2`, idem.user, idem.key).Scan(&prev, &reply); err != nil {
		return nil, err
	}
	if !bytes.Equal(prev, idem.digest[:]) {
		return nil, conflictVault
	}
	trimmed := bytes.TrimSpace(reply)
	// The result column defaults to jsonb '{}'. That is a reserved placeholder,
	// not a completed response: a concurrent retry while the first request is
	// still in flight must conflict rather than replay an empty 200.
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return nil, vaultError{409, "STATE_CONFLICT"}
	}
	var active bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(a.result->>'verified','false')<>'true' OR EXISTS(
 SELECT 1 FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 WHERE e.id=a.verified_entry AND e.owner_user_id=a.user_id AND v.epoch=a.verified_epoch
 AND v.state='verified' AND v.revoked_at IS NULL AND LEAST(v.retain_until,v.login_until,v.credential_expires_at,v.verification_due_at)>clock_timestamp()
 AND (a.verified_binding IS NULL OR EXISTS(SELECT 1 FROM task_auth_sessions b WHERE b.id=a.verified_binding AND b.entry_id=e.id
 AND b.material_version=v.version AND b.revoked_at IS NULL AND b.binding_until>clock_timestamp())))
 FROM auth_request_log a WHERE a.user_id=$1 AND a.request_id=$2`, idem.user, idem.key).Scan(&active); err != nil {
		return nil, err
	}
	if !active {
		return nil, staleVault
	}
	return reply, nil
}

func (v *vaultService) prepareEntryVerification(ctx context.Context, owner int64, entryID string, revision int64, taskID, actor int64, idem *vaultIdem, now time.Time) (*vaultVerifyPlan, error) {
	tx, err := v.pg.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Reject disabled or missing owners before any verification work.
	view, _, err := v.access(ctx, tx, owner, 0)
	if err != nil {
		return nil, err
	}
	if !view {
		return nil, deniedVault
	}
	replay, err := claimVaultIdem(ctx, tx, idem)
	if err != nil {
		return nil, err
	}
	if len(replay) > 0 {
		return &vaultVerifyPlan{owner: owner, actor: actor, idem: idem, replay: replay}, nil
	}
	e, err := db.VaultEntry(ctx, tx, entryID, owner, true, now)
	if err != nil {
		return nil, err
	}
	if revision > 0 && revision != e.Revision {
		return nil, staleVault
	}
	if !e.Live() {
		return nil, vaultError{409, "CHANNEL_UNSUPPORTED"}
	}
	switch e.State {
	case "pending", "stale", "verified":
	default:
		return nil, conflictVault
	}
	if !now.Before(e.Expires) || !now.Before(e.RetainUntil) || (e.LoginUntil != nil && !now.Before(*e.LoginUntil)) {
		return nil, conflictVault
	}
	if !v.isAdmin(owner) {
		return nil, deniedVault
	}
	denied, err := db.VaultHostDenied(ctx, tx, v.adminIDs(), e.Origin, e.Host)
	if err != nil {
		return nil, err
	}
	if denied {
		return nil, vaultError{409, "SCOPE_DENIED"}
	}
	contract, err := db.VaultOriginFor(ctx, tx, owner, e.Origin, e.Host)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, vaultError{409, "VERIFICATION_REQUIRED"}
		}
		return nil, err
	}
	if strings.TrimSpace(contract.VerifyURL) == "" {
		return nil, vaultError{409, "VERIFICATION_REQUIRED"}
	}
	eventID, ok, err := db.ReserveVaultVerification(ctx, tx, e.ID, taskID, now, av.Cooldown, av.HourlyBudget)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, vaultError{429, "BUDGET_EXCEEDED"}
	}
	payload, err := db.OpenVaultCredential(ctx, tx, e, now)
	if err != nil {
		return nil, vaultError{409, "MATERIAL_UNAVAILABLE"}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &vaultVerifyPlan{owner: owner, actor: actor, entry: e, taskID: taskID, contract: contract, payload: payload, eventID: eventID, startedAt: now, idem: idem}, nil
}

func (v *vaultService) prepareBindingVerification(ctx context.Context, user, taskID int64, bindingID string, revision int64, idem *vaultIdem, now time.Time) (*vaultVerifyPlan, error) {
	tx, err := v.pg.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	t, err := loadVaultTask(ctx, tx, taskID)
	if err != nil {
		return nil, err
	}
	view, manage, err := v.access(ctx, tx, user, taskID)
	if err != nil {
		return nil, err
	}
	if !view || !manage {
		return nil, deniedVault
	}
	replay, err := claimVaultIdem(ctx, tx, idem)
	if err != nil {
		return nil, err
	}
	if len(replay) > 0 {
		return &vaultVerifyPlan{owner: user, actor: user, taskID: taskID, idem: idem, replay: replay}, nil
	}
	b, err := db.LockVaultBinding(ctx, tx, taskID, bindingID, "", now)
	if err != nil {
		return nil, err
	}
	if revision != b.Revision {
		return nil, staleVault
	}
	if b.Owner != user {
		return nil, deniedVault
	}
	b.Project(t, now)
	if !b.CanBind || !now.Before(b.Until) || t.Ended || (t.Deadline != nil && !now.Before(*t.Deadline)) {
		return nil, conflictVault
	}
	switch b.State {
	case "pending", "stale", "verified":
	default:
		return nil, conflictVault
	}
	if !b.Live() {
		return nil, vaultError{409, "CHANNEL_UNSUPPORTED"}
	}
	if !v.isAdmin(b.Owner) {
		return nil, deniedVault
	}
	allowed, err := v.allowedInTask(ctx, tx, t, b.Entry)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, deniedVault
	}
	contract, err := db.VaultOriginFor(ctx, tx, b.Owner, b.Origin, b.Host)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, vaultError{409, "VERIFICATION_REQUIRED"}
		}
		return nil, err
	}
	if strings.TrimSpace(contract.VerifyURL) == "" {
		return nil, vaultError{409, "VERIFICATION_REQUIRED"}
	}
	eventID, ok, err := db.ReserveVaultVerification(ctx, tx, b.ID, taskID, now, av.Cooldown, av.HourlyBudget)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, vaultError{429, "BUDGET_EXCEEDED"}
	}
	payload, err := db.OpenVaultCredential(ctx, tx, b.Entry, now)
	if err != nil {
		return nil, vaultError{409, "MATERIAL_UNAVAILABLE"}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &vaultVerifyPlan{owner: b.Owner, actor: user, entry: b.Entry, taskID: taskID, bindingID: b.BindingID, taskEpoch: t.Epoch, contract: contract, payload: payload, eventID: eventID, startedAt: now, idem: idem}, nil
}

func (v *vaultService) runVerificationNetwork(ctx context.Context, plan *vaultVerifyPlan, now time.Time) (av.VerificationResult, int, bool) {
	if blocked, result := precheckCredential(plan.payload, now); blocked {
		return result, 0, false
	}
	return v.verifyWithContract(ctx, plan.taskID, plan.entry, plan.contract, plan.payload, now)
}

func verificationReply(state string, result av.VerificationResult, targetStatus int, sent bool, entry av.Entry, due *time.Time) vaultResponse {
	if state == "version_changed" {
		result = av.VerificationResult{State: state, Reason: "VERSION_CHANGED"}
		due = nil
	}
	if state != "verified" || !result.Passed {
		result.Passed = false
		result.ActorRef = ""
		due = nil
	}
	reply := vaultResponse{
		"synthetic": false, "sent": sent, "verified": result.Passed,
		"verification": verificationLabel(result), "reason": result.Reason,
		"state": state, "target_status": nil,
	}
	if targetStatus > 0 {
		reply["target_status"] = targetStatus
	}
	if due != nil {
		reply["verification_due_at"] = *due
	} else {
		reply["verification_due_at"] = nil
	}
	reply["verified_at"] = nil
	if result.Passed {
		reply["verified_at"] = result.VerifiedAt
	}
	reply["actor_ref"] = result.ActorRef
	reply["credential_expires_at"] = entry.Expires
	return reply
}

var (
	vaultAfterVerifyCommit func()
	vaultVerifyBegin       = func(ctx context.Context, pg *db.DB) (*sql.Tx, error) { return pg.BeginTx(ctx, nil) }
	vaultVerifyCommit      = func(tx *sql.Tx) error { return tx.Commit() }
)

func (v *vaultService) finishVerification(plan *vaultVerifyPlan, result av.VerificationResult, targetStatus int, sent bool, now time.Time) (vaultResponse, []int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tx, err := vaultVerifyBegin(ctx, v.pg)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	current, err := v.verificationCurrent(ctx, tx, plan)
	if err != nil {
		return nil, nil, err
	}
	if !current {
		result = av.VerificationResult{State: "version_changed", Reason: "VERSION_CHANGED"}
	}
	eventReason := result.Reason
	if eventReason == "" {
		eventReason = "INCONCLUSIVE"
	}
	changed := true
	var due *time.Time
	switch result.State {
	case "verified":
		ttl := time.Duration(plan.contract.VerifyTTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 300 * time.Second
		}
		d := now.Add(ttl)
		if d.After(plan.entry.Expires) {
			d = plan.entry.Expires
		}
		if d.After(plan.entry.RetainUntil) {
			d = plan.entry.RetainUntil
		}
		if plan.entry.LoginUntil != nil && d.After(*plan.entry.LoginUntil) {
			d = *plan.entry.LoginUntil
		}
		if !d.After(now) {
			return nil, nil, vaultError{409, "MATERIAL_UNAVAILABLE"}
		}
		due = &d
		result.VerifiedAt = now
		result.EvidenceUntil = &d
		changed, err = db.VaultVerifyUpdate(ctx, tx, plan.entry.ID, plan.entry.Version, plan.entry.Epoch, "verified", result.ActorRef, &now, &d, now)
	case "stale", "invalid", "expired":
		changed, err = db.VaultVerifyUpdate(ctx, tx, plan.entry.ID, plan.entry.Version, plan.entry.Epoch, result.State, "", nil, nil, now)
	}
	if err != nil {
		return nil, nil, err
	}
	state := result.State
	if !changed && result.State != "unchanged" {
		state = "version_changed"
		eventReason = "VERSION_CHANGED"
	}
	if plan.eventID > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE auth_session_events SET reason=$2,actor_id=NULLIF($3::bigint,0) WHERE id=$1 AND action='verify'`, plan.eventID, eventReason, plan.actor); err != nil {
			return nil, nil, err
		}
	}
	// Collect affected tasks inside this transaction (revoked now or still
	// bound) so route notifications match the exact state change.
	var affected []int64
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT task_id FROM task_auth_sessions
 WHERE entry_id=$1 AND (revoked_at IS NULL OR revoked_at=now())`, plan.entry.ID)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, nil, err
		}
		affected = append(affected, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, err
	}
	rows.Close()
	reply := verificationReply(state, result, targetStatus, sent, plan.entry, due)
	if plan.idem != nil {
		payload, err := json.Marshal(reply)
		if err != nil {
			return nil, nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE auth_request_log SET result=$1,verified_entry=$4,verified_epoch=$5,
 verified_binding=NULLIF($6,'')::uuid WHERE user_id=$2 AND request_id=$3`,
			string(payload), plan.idem.user, plan.idem.key, plan.entry.ID, plan.entry.Epoch+1, plan.bindingID); err != nil {
			return nil, nil, err
		}
	}
	if err := vaultVerifyCommit(tx); err != nil {
		return nil, nil, err
	}
	if hook := vaultAfterVerifyCommit; hook != nil {
		hook()
	}
	// Before publishing a positive verification reply, re-check current
	// authorization in a fresh PostgreSQL transaction so a revocation committed
	// between Commit and publication cannot return verified=true.
	if state == "verified" && current {
		verifyTx, beginErr := v.pg.BeginTx(ctx, nil)
		if beginErr != nil {
			return nil, nil, beginErr
		}
		stillCurrent, checkErr := v.verificationCurrentAtEpoch(ctx, verifyTx, plan, plan.entry.Epoch+1)
		_ = verifyTx.Rollback()
		if checkErr != nil {
			return nil, nil, checkErr
		}
		if !stillCurrent {
			return verificationReply("version_changed", av.VerificationResult{State: "version_changed", Reason: "VERSION_CHANGED"}, 0, false, plan.entry, nil), nil, nil
		}
	}
	return reply, affected, nil
}

func replayVerification(plan *vaultVerifyPlan) (vaultResponse, error) {
	var reply vaultResponse
	if err := json.Unmarshal(plan.replay, &reply); err != nil {
		return nil, err
	}
	return reply, nil
}

// verifyLiveEntryByID is the owner-only entry verification flow used by
// POST /api/auth-vault/entries/{eid}/verify and automatic verification.
func (v *vaultService) verifyLiveEntryByID(ctx context.Context, owner int64, entryID string, revision, actor int64, idem *vaultIdem, now time.Time) (vaultResponse, string, []int64, error) {
	plan, err := v.prepareEntryVerification(ctx, owner, entryID, revision, 0, actor, idem, now)
	if err != nil {
		return nil, "", nil, err
	}
	if len(plan.replay) > 0 {
		reply, err := replayVerification(plan)
		return reply, "OK", nil, err
	}
	netNow := time.Now().UTC()
	netCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	result, status, sent := v.runVerificationNetwork(netCtx, plan, netNow)
	doneNow := time.Now().UTC()
	reply, affected, err := v.finishVerification(plan, result, status, sent, doneNow)
	if err != nil {
		return nil, "", nil, err
	}
	reason := result.Reason
	if reason == "" {
		reason = "INCONCLUSIVE"
	}
	if reply["state"] == "version_changed" {
		reason = "VERSION_CHANGED"
	}
	return reply, reason, affected, nil
}

// verifyLiveBinding is the task-binding verification flow.
func (v *vaultService) verifyLiveBinding(ctx context.Context, user, taskID int64, bindingID string, revision int64, idem *vaultIdem, now time.Time) (vaultResponse, string, []int64, error) {
	plan, err := v.prepareBindingVerification(ctx, user, taskID, bindingID, revision, idem, now)
	if err != nil {
		return nil, "", nil, err
	}
	if len(plan.replay) > 0 {
		reply, err := replayVerification(plan)
		return reply, "OK", nil, err
	}
	netNow := time.Now().UTC()
	netCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	result, status, sent := v.runVerificationNetwork(netCtx, plan, netNow)
	doneNow := time.Now().UTC()
	reply, affected, err := v.finishVerification(plan, result, status, sent, doneNow)
	if err != nil {
		return nil, "", nil, err
	}
	reason := result.Reason
	if reason == "" {
		reason = "INCONCLUSIVE"
	}
	if reply["state"] == "version_changed" {
		reason = "VERSION_CHANGED"
	}
	return reply, reason, affected, nil
}

func (v *vaultService) autoVerifyEntry(ctx context.Context, owner int64, entryID string) error {
	now := time.Now().UTC()
	_, _, _, err := v.verifyLiveEntryByID(ctx, owner, entryID, 0, 0, nil, now)
	if err != nil {
		var ve vaultError
		if errors.As(err, &ve) && ve.reason == "VERIFICATION_REQUIRED" {
			return nil
		}
		return err
	}
	return nil
}
