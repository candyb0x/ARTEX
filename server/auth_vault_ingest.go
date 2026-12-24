package server

import (
	"context"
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

// defaultIgnoredCookies lists common analytics, preference, consent and CSRF
// cookies that never identify a session on their own. Operators can add more
// names through an origin's ignore_cookies contract.
var defaultIgnoredCookies = map[string]bool{
	"_ga": true, "_gid": true, "_gat": true, "_gcl_au": true, "_fbp": true, "_fbc": true,
	"__utma": true, "__utmb": true, "__utmc": true, "__utmt": true, "__utmz": true,
	"csrf": true, "csrf_token": true, "_csrf": true, "xsrf-token": true, "xsrf_token": true, "csrftoken": true,
	"theme": true, "lang": true, "locale": true, "i18n": true,
	"consent": true, "cookieconsent": true, "cookie_consent": true,
	"preferences": true, "timezone": true, "tz": true,
}

func ignoredCookie(name string, extra map[string]bool) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	if defaultIgnoredCookies[n] || extra[n] {
		return true
	}
	return strings.HasPrefix(n, "_ga_") || strings.HasPrefix(n, "__utm")
}

type extractDecision struct {
	allowed       bool
	redactHeaders []string
	until         time.Time
}

// invalidateExtractCache drops the short-lived allowlist decision cache after
// an operator changes origins or an approved task scope. A new epoch also
// prevents an in-flight refresh from publishing a stale decision.
func (v *vaultService) invalidateExtractCache() {
	if v == nil {
		return
	}
	v.extractMu.Lock()
	v.extractEpoch.Add(1)
	v.extractCache = map[string]extractDecision{}
	v.extractRefreshSet = map[string]uint64{}
	v.extractMu.Unlock()
}

func (v *vaultService) extractAllowed(ctx context.Context, origin, host string) (bool, error) {
	if v.extractAllowedFn != nil {
		return v.extractAllowedFn(ctx, origin, host, v.adminIDs())
	}
	if v.pg == nil {
		return false, nil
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
		} else if len(cfgs) == 1 {
			redact = append([]string(nil), cfgs[0].authHeaders...)
		}
	}
	dec := extractDecision{allowed: allowed, redactHeaders: redact, until: time.Now().Add(5 * time.Second)}
	v.extractMu.Lock()
	if v.extractEpoch.Load() == epoch {
		if v.extractCache == nil {
			v.extractCache = map[string]extractDecision{}
		}
		v.extractCache[key] = dec
	}
	v.extractMu.Unlock()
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
	owner       int64
	ignore      map[string]bool
	authHeaders []string
	autoVerify  bool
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
	admins := v.adminIDs()
	if len(admins) == 0 {
		return nil, nil
	}
	rows, err := v.pg.QueryContext(ctx, `SELECT o.owner_user_id,o.ignore_cookies,o.auth_headers,o.auto_verify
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
		var ignoreRaw, headersRaw string
		var auto bool
		if err := rows.Scan(&owner, &ignoreRaw, &headersRaw, &auto); err != nil {
			return nil, err
		}
		if !v.isAdmin(owner) || seen[owner] {
			continue
		}
		seen[owner] = true
		cfg := ingestConfig{owner: owner, ignore: av.ParseIgnoreCookies(ignoreRaw), autoVerify: auto}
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
	// A target permission is not consent to take custody. Never assign a
	// record to the first administrator or copy it to multiple owners.
	if len(out) != 1 {
		return nil, nil
	}
	return out, nil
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
	candidates  []extractCandidate
	invalidated []string
}

// parseAuthExchange extracts at most one credential candidate per identity from
// one request/response exchange. Components from different exchanges or
// ambiguous duplicate fields are never combined. It also reports the request
// credential's fingerprint when the response explicitly deletes a required
// cookie so the caller can terminate the matching live entry.
func parseAuthExchange(e traffic.AuthTraffic, cfg ingestConfig, at time.Time) exchangeParse {
	if e.URL == nil {
		return exchangeParse{}
	}
	origin, host, err := av.NormalizeOrigin(e.URL.Scheme + "://" + e.URL.Host)
	if err != nil {
		return exchangeParse{}
	}
	if e.ResponseStatus == http.StatusUnauthorized {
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
		if scheme, token, ok := av.AuthorizationCredential(authorization); ok && scheme == "bearer" {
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
	// credential and never produces a new candidate.
	for _, c := range reqCookies {
		if deletions[strings.ToLower(c.Name)] {
			if oldFingerprint != "" {
				return exchangeParse{invalidated: []string{oldFingerprint}}
			}
			return exchangeParse{}
		}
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
		if scheme == "bearer" {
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
	for _, cfg := range configs {
		parsed := parseAuthExchange(e, cfg, at)
		for _, fp := range parsed.invalidated {
			tx, err := v.pg.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			if _, err := db.InvalidateVaultCredentialByFingerprint(ctx, tx, cfg.owner, origin, fp, "SESSION_CLEARED"); err != nil {
				_ = tx.Rollback()
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
		for _, cand := range parsed.candidates {
			tx, err := v.pg.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			res, err := v.pg.IngestVaultCredential(ctx, tx, db.VaultIngestInput{
				Owner: cfg.owner, Origin: origin, Host: host, AuthKind: cand.payload.AuthKind,
				Mode: "reusable", SourceRef: sourceRef, Payload: cand.payload, ExtractedAt: at,
				SupersedesFingerprint: cand.supersedes,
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
