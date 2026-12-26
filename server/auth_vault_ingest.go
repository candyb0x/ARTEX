package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/Autumn-27/artex/traffic"
)

func ignoredCookie(name string, extra map[string]bool) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	return av.IsNoiseCookie(n) || extra[n]
}

func allVolatileCookies(cookies []av.CredentialCookie) bool {
	if len(cookies) == 0 {
		return false
	}
	for _, c := range cookies {
		if !av.IsVolatileCookie(c.Name) {
			return false
		}
	}
	return true
}

func stableCookieAnchors(origin string, cookies []av.CredentialCookie) []db.VaultCookieAnchor {
	var out []db.VaultCookieAnchor
	for _, c := range cookies {
		if c.Name == "" || c.Value == "" || av.IsVolatileCookie(c.Name) {
			continue
		}
		h, err := db.VaultCookieAnchorHMAC(origin, c.Name, c.Value)
		if err != nil {
			continue
		}
		out = append(out, db.VaultCookieAnchor{Name: c.Name, ValueHMAC: h})
	}
	return out
}

type extractDecision struct {
	allowed       bool
	redactHeaders []string
	until         time.Time
}

// invalidateExtractCache drops the short-lived policy and denylist caches
// after an operator changes origins, denylist rules or an approved task scope.
// New epochs prevent an in-flight refresh from publishing a stale decision.
func (v *vaultService) invalidateExtractCache() {
	if v == nil {
		return
	}
	v.extractMu.Lock()
	// Invalidate both caches before making the next generation visible.
	// A new decision must never be computed against the old exclusions.
	v.invalidateDenylistCache()
	v.extractEpoch.Add(1)
	v.extractCache = map[string]extractDecision{}
	v.extractRefreshSet = map[string]uint64{}
	v.extractMu.Unlock()
}

func (v *vaultService) invalidateDenylistCache() {
	if v == nil {
		return
	}
	v.denylistMu.Lock()
	v.denylistEpoch.Add(1)
	v.denylistRules = nil
	v.denylistUntil = time.Time{}
	v.denylistLoaded = false
	v.denylistMu.Unlock()
}

func (v *vaultService) loadDenylistRules(ctx context.Context) ([]av.DenylistRule, error) {
	if v == nil {
		return nil, nil
	}
	now := time.Now()
	v.denylistMu.Lock()
	if v.denylistLoaded && now.Before(v.denylistUntil) {
		rules := append([]av.DenylistRule(nil), v.denylistRules...)
		v.denylistMu.Unlock()
		return rules, nil
	}
	epoch := v.denylistEpoch.Load()
	v.denylistMu.Unlock()

	admins := v.adminIDs()
	var rules []av.DenylistRule
	var err error
	if v.denylistLoadFn != nil {
		rules, err = v.denylistLoadFn(ctx, admins)
	} else if v.pg != nil {
		rules, err = db.ListActiveVaultDenylistRules(ctx, v.pg, admins)
	} else {
		return nil, errors.New("exclusion rules unavailable")
	}
	if err != nil {
		return nil, err
	}
	v.denylistMu.Lock()
	if v.denylistEpoch.Load() != epoch {
		v.denylistMu.Unlock()
		return nil, errors.New("exclusion rules changed during read")
	}
	v.denylistRules = append([]av.DenylistRule(nil), rules...)
	v.denylistUntil = time.Now().Add(5 * time.Second)
	v.denylistLoaded = true
	v.denylistMu.Unlock()
	return rules, nil
}

// isCaptureDenied evaluates the optional capture denylist on the parallel
// ingest pipeline. An empty denylist denies nothing (capture-all by default
// in non-strict live mode).
func (v *vaultService) isCaptureDenied(ctx context.Context, origin, host string) (bool, error) {
	rules, err := v.loadDenylistRules(ctx)
	if err != nil {
		v.permissionUnknown.Add(1)
		return true, err
	}
	return av.DenylistMatches(rules, origin, host), nil
}

func (v *vaultService) extractAllowed(ctx context.Context, origin, host string) (bool, error) {
	if v.extractAllowedFn != nil {
		return v.extractAllowedFn(ctx, origin, host, v.adminIDs())
	}
	if v.pg == nil {
		return false, nil
	}
	denied, err := v.isCaptureDenied(ctx, origin, host)
	if err != nil || denied {
		return false, err
	}
	if !v.strict {
		return v.resolveDefaultOwner(ctx) > 0, nil
	}
	return v.pg.VaultExtractionAllowed(ctx, origin, host, v.adminIDs())
}

func (v *vaultService) extractConfigs(ctx context.Context, origin, host string) ([]ingestConfig, error) {
	if v.extractConfigsFn != nil {
		return v.extractConfigsFn(ctx, origin, host)
	}
	if v.pg == nil {
		return nil, nil
	}
	return v.ingestConfigs(ctx, origin, host)
}

// refreshExtractDecision performs the only database lookup for an allowlist
// cache entry. Callers on the proxy path never invoke it synchronously.
func (v *vaultService) refreshExtractDecision(ctx context.Context, key, origin, host string, epoch uint64) extractDecision {
	allowed, err := v.extractAllowed(ctx, origin, host)
	if err != nil {
		v.permissionUnknown.Add(1)
		allowed = false
	}
	var redact []string
	if allowed {
		if cfgs, cerr := v.extractConfigs(ctx, origin, host); cerr != nil {
			v.permissionUnknown.Add(1)
			allowed = false
		} else if len(cfgs) != 1 || !v.isAdmin(cfgs[0].owner) {
			allowed = false
		} else {
			redact = append([]string(nil), cfgs[0].authHeaders...)
		}
	}
	dec := extractDecision{allowed: allowed, redactHeaders: redact, until: time.Now().Add(5 * time.Second)}
	v.extractMu.Lock()
	defer v.extractMu.Unlock()
	if v.extractEpoch.Load() != epoch || ctx.Err() != nil {
		return extractDecision{}
	}
	if v.extractCache == nil {
		v.extractCache = map[string]extractDecision{}
	}
	v.extractCache[key] = dec
	return dec
}

func (v *vaultService) triggerExtractRefresh(key, origin, host string) {
	if v == nil {
		return
	}
	v.extractMu.Lock()
	epoch := v.extractEpoch.Load()
	if v.extractRefreshSet == nil {
		v.extractRefreshSet = map[string]uint64{}
	}
	if pendingEpoch, ok := v.extractRefreshSet[key]; ok && pendingEpoch == epoch {
		v.extractMu.Unlock()
		return
	}
	max := v.extractRefreshMax
	if max <= 0 {
		max = 8
	}
	if len(v.extractRefreshSet) >= max {
		v.queueFull.Add(1)
		v.extractMu.Unlock()
		return
	}
	v.extractRefreshSet[key] = epoch
	v.extractRefreshWG.Add(1)
	v.extractMu.Unlock()
	go func() {
		defer v.extractRefreshWG.Done()
		timeout := v.extractRefreshTimeout
		if timeout <= 0 {
			timeout = 2 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		v.refreshExtractDecision(ctx, key, origin, host, epoch)
		v.extractMu.Lock()
		if pendingEpoch, ok := v.extractRefreshSet[key]; ok && pendingEpoch == epoch {
			delete(v.extractRefreshSet, key)
		}
		v.extractMu.Unlock()
	}()
}

// cachedExtractDecision is the non-blocking path used by proxy callbacks. A
// miss or expired entry fails closed immediately and schedules a bounded,
// deduplicated refresh that contains only origin/host maintenance metadata.
func (v *vaultService) cachedExtractDecision(u *url.URL) extractDecision {
	if v == nil || !v.live || (v.pg == nil && v.extractAllowedFn == nil) || u == nil {
		return extractDecision{}
	}
	origin, host, err := av.NormalizeOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return extractDecision{}
	}
	key := origin + "\x00" + host
	now := time.Now()
	v.extractMu.Lock()
	if d, ok := v.extractCache[key]; ok && now.Before(d.until) {
		v.extractMu.Unlock()
		return d
	}
	v.extractMu.Unlock()
	v.triggerExtractRefresh(key, origin, host)
	return extractDecision{}
}

// lookupExtractDecision is the synchronous helper used by tests and
// administrative pre-warming. Proxy callbacks use cachedExtractDecision.
func (v *vaultService) lookupExtractDecision(u *url.URL) extractDecision {
	if v == nil || !v.live || u == nil || (v.pg == nil && v.extractAllowedFn == nil) {
		return extractDecision{}
	}
	origin, host, err := av.NormalizeOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return extractDecision{}
	}
	key := origin + "\x00" + host
	v.extractMu.Lock()
	epoch := v.extractEpoch.Load()
	if d, ok := v.extractCache[key]; ok && time.Now().Before(d.until) {
		v.extractMu.Unlock()
		return d
	}
	v.extractMu.Unlock()
	timeout := v.extractRefreshTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return v.refreshExtractDecision(ctx, key, origin, host, epoch)
}

// warmExtractDecision refreshes one explicitly changed origin outside the
// proxy callback, for example immediately after an operator updates a
// contract. Failures still fail closed.
func (v *vaultService) warmExtractDecision(ctx context.Context, u *url.URL) extractDecision {
	if v == nil || !v.live || u == nil || (v.pg == nil && v.extractAllowedFn == nil) {
		return extractDecision{}
	}
	origin, host, err := av.NormalizeOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return extractDecision{}
	}
	key := origin + "\x00" + host
	v.extractMu.Lock()
	epoch := v.extractEpoch.Load()
	v.extractMu.Unlock()
	return v.refreshExtractDecision(ctx, key, origin, host, epoch)
}

func (v *vaultService) warmExtractOrigin(ctx context.Context, origin string) {
	if v == nil || origin == "" {
		return
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return
	}
	u.Path = "/"
	v.warmExtractDecision(ctx, u)
}

func (v *vaultService) waitExtractRefreshes() {
	if v != nil {
		v.extractRefreshWG.Wait()
	}
}

// allowTraffic runs before the proxy copies any header for the vault. It never
// waits for the database: cache misses fail closed and warm asynchronously.
func (v *vaultService) allowTraffic(u *url.URL) bool {
	return v.cachedExtractDecision(u).allowed
}

// redactHeadersForURL returns any operator-configured custom auth headers that
// the recording proxy should scrub alongside Cookie/Authorization/Set-Cookie
// before storing an exchange for a vault-managed origin.
func (v *vaultService) redactHeadersForURL(u *url.URL) []string {
	return v.cachedExtractDecision(u).redactHeaders
}

type ingestConfig struct {
	owner             int64
	ignore            map[string]bool
	authHeaders       []string
	autoVerify        bool
	hasVerifyContract bool
}

type autoVerifyJob struct {
	owner   int64
	entryID string
}

// enqueueAutoVerify hands a fresh or rotated entry to the bounded worker pool
// started by vaultService.run. The queue never blocks the ingest worker and
// drops (counting) when full.
func (v *vaultService) enqueueAutoVerify(owner int64, entryID string) {
	select {
	case v.autoVerifyCh <- autoVerifyJob{owner: owner, entryID: entryID}:
	default:
		v.recordQueueFull()
	}
}

func (v *vaultService) autoVerifyWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-v.autoVerifyCh:
			work, cancel := context.WithTimeout(ctx, 15*time.Second)
			if err := v.autoVerifyEntry(work, job.owner, job.entryID); err != nil && ctx.Err() == nil {
				v.writeErrors.Add(1)
				slog.Warn("vault automatic verification failed", "reason", errorCode(err))
			}
			cancel()
		}
	}
}

func (v *vaultService) ingestConfigs(ctx context.Context, origin, host string) ([]ingestConfig, error) {
	denied, err := v.isCaptureDenied(ctx, origin, host)
	if err != nil || denied {
		return nil, err
	}
	admins := v.adminIDs()
	if len(admins) == 0 {
		return nil, nil
	}
	rows, err := v.pg.QueryContext(ctx, `SELECT o.owner_user_id,o.ignore_cookies,o.auth_headers,o.auto_verify,o.verify_url
 FROM auth_vault_origins o
 JOIN users u ON u.id=o.owner_user_id
 WHERE u.disabled_at IS NULL
   AND o.owner_user_id=ANY($3::bigint[])
   AND ((o.host_only=true AND o.host=$2) OR (o.host_only=false AND o.origin=$1))
 ORDER BY o.owner_user_id, (o.origin=$1) DESC, o.id`, origin, host, admins)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ingestConfig
	seen := map[int64]bool{}
	for rows.Next() {
		var owner int64
		var ignoreRaw, headersRaw, verifyURL string
		var auto bool
		if err := rows.Scan(&owner, &ignoreRaw, &headersRaw, &auto, &verifyURL); err != nil {
			return nil, err
		}
		if !v.isAdmin(owner) || seen[owner] {
			continue
		}
		seen[owner] = true
		cfg := ingestConfig{
			owner:             owner,
			ignore:            av.ParseIgnoreCookies(ignoreRaw),
			autoVerify:        auto,
			hasVerifyContract: strings.TrimSpace(verifyURL) != "",
		}
		for _, h := range av.ParseAuthHeaders(headersRaw) {
			if !strings.EqualFold(h, "cookie") && !strings.EqualFold(h, "authorization") && av.ValidateAuthHeaderName(h) {
				cfg.authHeaders = append(cfg.authHeaders, h)
			}
		}
		out = append(out, cfg)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 1 {
		return out, nil
	}
	if len(out) > 1 {
		return nil, nil
	}
	// In default live mode (non-strict), capture all non-denylisted traffic
	// under the default vault owner without requiring an allowlist row.
	if !v.strict {
		if owner := v.resolveDefaultOwner(ctx); owner > 0 {
			return []ingestConfig{{owner: owner}}, nil
		}
	}
	return nil, nil
}

// captureTraffic runs in the proxy response path. It never blocks the target
// response: the fully copied header snapshot is queued to the vault worker;
// a full queue drops the exchange and counts it.
func (v *vaultService) captureTraffic(e traffic.AuthTraffic) {
	if v == nil || !v.live || e.URL == nil {
		return
	}
	select {
	case v.ingest <- e:
	default:
		v.recordQueueFull()
	}
}

func headerValuesFold(h http.Header, name string) []string {
	var out []string
	for k, vv := range h {
		if strings.EqualFold(k, name) {
			for _, v := range vv {
				if strings.TrimSpace(v) != "" {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

func appendUnique(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func sameSiteName(s http.SameSite) string {
	switch s {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return ""
	}
}

type parsedSetCookie struct {
	cookie   av.CredentialCookie
	deletion bool
}

func parseResponseCookies(values []string, host, requestPath string, at time.Time) []parsedSetCookie {
	resp := &http.Response{Header: http.Header{"Set-Cookie": values}}
	var out []parsedSetCookie
	for _, c := range resp.Cookies() {
		if c == nil || strings.TrimSpace(c.Name) == "" {
			continue
		}
		name := strings.TrimSpace(c.Name)
		deletion := c.MaxAge < 0 || (c.MaxAge == 0 && !c.Expires.IsZero() && !at.Before(c.Expires))
		if deletion {
			out = append(out, parsedSetCookie{cookie: av.CredentialCookie{Name: name, Value: c.Value}, deletion: true})
			continue
		}
		if c.Value == "" {
			continue
		}
		domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.Domain)), ".")
		hostOnly := domain == ""
		if domain != "" {
			if domain == host {
				hostOnly = true
			} else if _, isIP := parseIPHost(host); isIP || !(host == domain || strings.HasSuffix(host, "."+domain)) {
				// Browser would reject this Set-Cookie for the origin.
				continue
			}
		}
		path := c.Path
		if path == "" || path[0] != '/' {
			path = av.DefaultCookiePath(requestPath)
		}
		cc := av.CredentialCookie{
			Name: name, Value: c.Value, Domain: domain, Path: path, HostOnly: hostOnly,
			Secure: c.Secure, HTTPOnly: c.HttpOnly, SameSite: sameSiteName(c.SameSite), MaxAge: c.MaxAge,
		}
		if !c.Expires.IsZero() {
			exp := c.Expires.UTC()
			cc.Expires = &exp
		}
		out = append(out, parsedSetCookie{cookie: cc})
	}
	return out
}

func parseIPHost(host string) (string, bool) {
	if net.ParseIP(host) == nil {
		return "", false
	}
	return host, true
}

func cookieLess(a, b av.CredentialCookie) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Value < b.Value
}

type extractCandidate struct {
	payload    av.CredentialPayload
	supersedes string
}

type exchangeParse struct {
	candidates     []extractCandidate
	invalidated    []string
	deletedCookies []av.CredentialCookie
	stale          []string
	staleCookies   []av.CredentialCookie
	staleReason    string
}

// parseAuthExchange extracts at most one credential candidate per identity from
// one request/response exchange. Components from different exchanges or
// ambiguous duplicate fields are never combined. It also reports the request
// credential's fingerprint when the response explicitly deletes a required
// cookie (invalidate) or returns 401 / a login redirect (stale).
func parseAuthExchange(e traffic.AuthTraffic, cfg ingestConfig, at time.Time) exchangeParse {
	if e.URL == nil {
		return exchangeParse{}
	}
	origin, host, err := av.NormalizeOrigin(e.URL.Scheme + "://" + e.URL.Host)
	if err != nil {
		return exchangeParse{}
	}
	path := e.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	reqCookieVals := headerValuesFold(e.RequestHeader, "Cookie")
	var reqCookies []av.CredentialCookie
	ambiguous := false
	if len(reqCookieVals) > 0 {
		r := &http.Request{Header: http.Header{"Cookie": reqCookieVals}}
		seen := map[string]string{}
		for _, c := range r.Cookies() {
			name := strings.TrimSpace(c.Name)
			if name == "" || strings.TrimSpace(c.Value) == "" || ignoredCookie(name, cfg.ignore) {
				continue
			}
			if prev, ok := seen[name]; ok && prev != c.Value {
				ambiguous = true
				break
			}
			seen[name] = c.Value
			reqCookies = append(reqCookies, av.CredentialCookie{Name: name, Value: c.Value, Path: "/", HostOnly: true})
		}
	}
	if ambiguous {
		return exchangeParse{}
	}

	authValues := appendUnique(headerValuesFold(e.RequestHeader, "Authorization"))
	authorization := ""
	if len(authValues) > 1 {
		return exchangeParse{}
	}
	if len(authValues) == 1 {
		if _, _, ok := av.AuthorizationCredential(authValues[0]); ok {
			authorization = strings.TrimSpace(authValues[0])
		}
	}
	var customHeaders map[string]string
	for _, name := range cfg.authHeaders {
		vals := appendUnique(headerValuesFold(e.RequestHeader, name))
		if len(vals) > 1 {
			return exchangeParse{}
		}
		if len(vals) == 1 {
			if customHeaders == nil {
				customHeaders = map[string]string{}
			}
			customHeaders[http.CanonicalHeaderKey(name)] = strings.TrimSpace(vals[0])
		}
	}

	respSetRaw := headerValuesFold(e.ResponseHeader, "Set-Cookie")
	parsed := parseResponseCookies(respSetRaw, host, path, at)
	deletions := map[string]bool{}
	responseByName := map[string]av.CredentialCookie{}
	for _, p := range parsed {
		if ignoredCookie(p.cookie.Name, cfg.ignore) {
			continue
		}
		lower := strings.ToLower(p.cookie.Name)
		if p.deletion {
			deletions[lower] = true
			for k := range responseByName {
				if strings.EqualFold(k, p.cookie.Name) {
					delete(responseByName, k)
				}
			}
			continue
		}
		// A deletion followed by a new value for the same cookie name in one
		// response is a rotation, not a logout.
		deletions[lower] = false
		responseByName[p.cookie.Name] = p.cookie
	}

	requestPayload := av.CredentialPayload{
		Origin: origin, AuthKind: "", Cookies: append([]av.CredentialCookie(nil), reqCookies...),
		Authorization: authorization, Headers: customHeaders, ExtractedAt: at,
	}
	requestPayload.AuthKind = classifyAuthKind(requestPayload)
	var oldFingerprint string
	if requestPayload.HasMaterial() && requestPayload.AuthKind != "" {
		if scheme, token, ok := av.AuthorizationCredential(authorization); ok && (scheme == "bearer" || scheme == "github-bearer") {
			if info, err := av.ParseJWT(token); err == nil && info.Expires != nil && !at.Before(*info.Expires) {
				requestPayload.Authorization = ""
				requestPayload.AuthKind = classifyAuthKind(requestPayload)
			}
		}
		if requestPayload.HasMaterial() && requestPayload.AuthKind != "" {
			if fp, err := db.VaultFingerprint(requestPayload); err == nil {
				oldFingerprint = fp
			}
		}
	}
	// A logout / session deletion exchange terminates the matching stored
	// credential and never produces a new candidate. Ignore deletions of
	// purely volatile auxiliary cookies when stable session cookies remain.
	var deletedStable []av.CredentialCookie
	deletedAny := false
	for _, c := range reqCookies {
		if deletions[strings.ToLower(c.Name)] {
			deletedAny = true
			if !av.IsVolatileCookie(c.Name) {
				deletedStable = append(deletedStable, c)
			}
		}
	}
	if len(deletedStable) > 0 || (deletedAny && allVolatileCookies(reqCookies)) {
		if oldFingerprint != "" || len(deletedStable) > 0 {
			var fps []string
			if oldFingerprint != "" {
				fps = []string{oldFingerprint}
			}
			return exchangeParse{invalidated: fps, deletedCookies: deletedStable}
		}
		return exchangeParse{}
	}
	// Unauthorized or login-redirect responses never produce a fresh candidate;
	// if the request carried an existing credential, mark that entry stale so
	// agents stop using an expired/rejected session immediately.
	if e.ResponseStatus == http.StatusUnauthorized {
		if oldFingerprint != "" || len(reqCookies) > 0 {
			var fps []string
			if oldFingerprint != "" {
				fps = []string{oldFingerprint}
			}
			return exchangeParse{stale: fps, staleCookies: reqCookies, staleReason: "AUTHENTICATION_REQUIRED"}
		}
		return exchangeParse{}
	}
	if loginRedirect(e.ResponseStatus, e.ResponseHeader) {
		if oldFingerprint != "" || len(reqCookies) > 0 {
			var fps []string
			if oldFingerprint != "" {
				fps = []string{oldFingerprint}
			}
			return exchangeParse{stale: fps, staleCookies: reqCookies, staleReason: "LOGIN_REDIRECT"}
		}
		return exchangeParse{}
	}

	// Login-style response: no request credential, new session cookies issued.
	if !requestPayload.HasMaterial() {
		if len(responseByName) == 0 {
			return exchangeParse{}
		}
		cookies := make([]av.CredentialCookie, 0, len(responseByName))
		for _, c := range responseByName {
			cookies = append(cookies, c)
		}
		if allVolatileCookies(cookies) {
			return exchangeParse{}
		}
		sort.Slice(cookies, func(i, j int) bool { return cookieLess(cookies[i], cookies[j]) })
		payload := av.CredentialPayload{Origin: origin, AuthKind: av.AuthCookie, Cookies: cookies, ExtractedAt: at}
		return exchangeParse{candidates: []extractCandidate{{payload: payload}}}
	}

	// Request credential: apply same-name refreshes and merge newly issued
	// non-ignored cookies from a successful response. Unrelated failures never
	// add cookies, and different requests are still never combined.
	cookies := append([]av.CredentialCookie(nil), requestPayload.Cookies...)
	updated := false
	if e.ResponseStatus >= 200 && e.ResponseStatus < 400 {
		byName := map[string]int{}
		for i := range cookies {
			byName[cookies[i].Name] = i
		}
		for name, nc := range responseByName {
			if i, ok := byName[name]; ok {
				cookies[i] = nc
			} else {
				cookies = append(cookies, nc)
				byName[name] = len(cookies) - 1
			}
			updated = true
		}
	}
	payload := requestPayload
	payload.Cookies = cookies
	sort.Slice(payload.Cookies, func(i, j int) bool { return cookieLess(payload.Cookies[i], payload.Cookies[j]) })
	payload.AuthKind = classifyAuthKind(payload)
	if payload.AuthKind == "" {
		return exchangeParse{}
	}
	// Do not ingest cookie-only traffic whose cookies are exclusively known
	// rolling/auxiliary cookies (e.g., anonymous _gh_sess, __cf_bm, AWSALB).
	if payload.AuthKind == av.AuthCookie && allVolatileCookies(payload.Cookies) {
		return exchangeParse{}
	}
	// An expired JWT that was cleared above may leave only headers; keep the
	// rewritten payload rather than the original request.
	payload.Authorization = requestPayload.Authorization
	cand := extractCandidate{payload: payload}
	if updated && oldFingerprint != "" {
		cand.supersedes = oldFingerprint
	}
	return exchangeParse{candidates: []extractCandidate{cand}}
}

func classifyAuthKind(p av.CredentialPayload) string {
	hasCookie := len(p.Cookies) > 0
	hasAuth := p.Authorization != ""
	hasHeader := len(p.Headers) > 0
	if hasCookie && (hasAuth || hasHeader) {
		return av.AuthComposite
	}
	if hasAuth {
		scheme, token, ok := av.AuthorizationCredential(p.Authorization)
		if !ok {
			return ""
		}
		if scheme == "bearer" || scheme == "github-bearer" {
			if _, err := av.ParseJWT(token); err == nil {
				return av.AuthJWT
			}
			return av.AuthBearer
		}
		return av.AuthHeader
	}
	if hasHeader {
		return av.AuthHeader
	}
	if hasCookie {
		return av.AuthCookie
	}
	return ""
}

func proxyActorRef(p av.CredentialPayload) string {
	if p.Authorization != "" {
		if token, ok := av.BearerToken(p.Authorization); ok {
			if info, err := av.ParseJWT(token); err == nil {
				for _, key := range []string{"preferred_username", "username", "email", "sub"} {
					if raw, ok := info.Claims[key].(string); ok {
						if actor := safeActorRef(raw); actor != "" && !looksSignedOut(actor) {
							return actor
						}
					}
				}
			}
		}
	}
	if p.AuthKind != "" {
		return "proxy:" + p.AuthKind
	}
	return "proxy"
}

func (v *vaultService) ingestExchange(ctx context.Context, e traffic.AuthTraffic) error {
	if e.URL == nil {
		return nil
	}
	origin, host, err := av.NormalizeOrigin(e.URL.Scheme + "://" + e.URL.Host)
	if err != nil {
		return err
	}
	configs, err := v.ingestConfigs(ctx, origin, host)
	if err != nil || len(configs) == 0 {
		return err
	}
	at := e.ObservedAt.UTC()
	if at.IsZero() || at.After(time.Now().UTC().Add(time.Minute)) {
		at = time.Now().UTC()
	}
	sourceRef := "proxy"
	if e.FlowID != "" {
		sourceRef = "proxy:" + e.FlowID
	}
	if len(sourceRef) > 128 {
		sourceRef = sourceRef[:128]
	}
	exchangeActive := e.ResponseStatus >= 200 && e.ResponseStatus < 400 && !loginRedirect(e.ResponseStatus, e.ResponseHeader)
	for _, cfg := range configs {
		parsed := parseAuthExchange(e, cfg, at)
		deletedAnchors := stableCookieAnchors(origin, parsed.deletedCookies)
		if len(parsed.invalidated) > 0 || len(deletedAnchors) > 0 {
			fps := parsed.invalidated
			if len(fps) == 0 {
				fps = []string{""}
			}
			for _, fp := range fps {
				tx, err := v.pg.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				if _, err := db.InvalidateVaultCredentialByFingerprint(ctx, tx, cfg.owner, origin, fp, "SESSION_CLEARED", deletedAnchors...); err != nil {
					_ = tx.Rollback()
					return err
				}
				if err := tx.Commit(); err != nil {
					return err
				}
			}
		}
		staleAnchors := stableCookieAnchors(origin, parsed.staleCookies)
		if len(parsed.stale) > 0 || len(staleAnchors) > 0 {
			fps := parsed.stale
			if len(fps) == 0 {
				fps = []string{""}
			}
			for _, fp := range fps {
				tx, err := v.pg.BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				if _, err := db.StaleVaultCredentialByFingerprint(ctx, tx, cfg.owner, origin, fp, parsed.staleReason, staleAnchors...); err != nil {
					_ = tx.Rollback()
					return err
				}
				if err := tx.Commit(); err != nil {
					return err
				}
			}
		}
		for _, cand := range parsed.candidates {
			autoActivate := !v.strict && !cfg.hasVerifyContract && exchangeActive
			actorRef := ""
			if autoActivate {
				actorRef = proxyActorRef(cand.payload)
			}
			tx, err := v.pg.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			res, err := v.pg.IngestVaultCredential(ctx, tx, db.VaultIngestInput{
				Owner: cfg.owner, Origin: origin, Host: host, AuthKind: cand.payload.AuthKind,
				Mode: "reusable", SourceRef: sourceRef, ActorRef: actorRef, AutoActivate: autoActivate,
				Payload: cand.payload, ExtractedAt: at, SupersedesFingerprint: cand.supersedes,
			})
			if err != nil {
				_ = tx.Rollback()
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			if (res.Action == "created" || res.Action == "rotated") && cfg.autoVerify {
				v.enqueueAutoVerify(cfg.owner, res.EntryID)
			}
		}
	}
	return nil
}

// errorCode reduces errors to an enum-like label so logs can never include
// credential material or target URLs.
func errorCode(err error) string {
	if err == nil {
		return ""
	}
	if ve, ok := err.(vaultError); ok {
		return ve.reason
	}
	return "UNAVAILABLE"
}
