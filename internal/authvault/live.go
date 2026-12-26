package authvault

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// Live (real) credential support. Unlike the offline fixture, a live entry
// carries cryptographically sealed session material extracted from authorized
// proxy traffic and is only usable after a verification contract confirms it.
const (
	SourceSynthetic = "synthetic"
	SourceProxy     = "proxy"
	SourceManual    = "manual"

	AuthCookie    = "cookie"
	AuthBearer    = "bearer"
	AuthJWT       = "jwt"
	AuthHeader    = "header"
	AuthComposite = "composite"

	LiveOperation = "managed_http"
	LiveTool      = "managed_http_request"
	AcquireTool   = "acquire_auth_session"
	DiscoveryTool = "list_auth_sessions"

	// LiveLifetime caps the retention of an extracted credential whose own
	// expiry is unknown (session cookies, opaque tokens with no expiry field).
	LiveLifetime = 8 * time.Hour
	// MaxVerifyBody bounds the response body read during a verification call.
	MaxVerifyBody = 64 << 10
	// MaxManagedBody bounds the response body returned to the agent.
	MaxManagedBody = 256 << 10
	// MaxManagedRequestBody bounds the request body sent by managed_http_request.
	MaxManagedRequestBody = 128 << 10
)

// IsLiveSource reports whether source names a real (non-synthetic) entry.
func IsLiveSource(source string) bool {
	return source == SourceProxy || source == SourceManual
}

// IsEmptySource treats legacy rows and test fixtures without a source kind as
// the original synthetic profile.
func IsEmptySource(source string) bool {
	return source == "" || source == SourceSynthetic
}

// NormalizeHost canonicalizes a bare host name for comparisons. It rejects
// wildcards, credentials, whitespace and ambiguous trailing dots.
func NormalizeHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 253 {
		return "", errors.New("invalid host")
	}
	if strings.ContainsAny(raw, " \t\r\n/\\@?*") {
		return "", errors.New("invalid host")
	}
	// Accept host:port input by stripping a port when present.
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if p == "" {
			return "", errors.New("invalid host")
		}
		if n, err := strconv.Atoi(p); err != nil || n <= 0 || n > 65535 {
			return "", errors.New("invalid port")
		}
		raw = h
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	raw = strings.TrimSuffix(strings.ToLower(raw), ".")
	if raw == "" {
		return "", errors.New("invalid host")
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String(), nil
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil || ascii == "" {
		return "", errors.New("invalid host")
	}
	ascii = strings.ToLower(ascii)
	if strings.HasPrefix(ascii, ".") || strings.Contains(ascii, "..") {
		return "", errors.New("invalid host")
	}
	return ascii, nil
}

// NormalizeOrigin returns the canonical origin (scheme://host[:port], with the
// default port omitted) and its host for a configured origin string.
func NormalizeOrigin(raw string) (origin, host string, err error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil {
		return "", "", errors.New("invalid origin")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", errors.New("origin must not include a path or query")
	}
	return originOfURL(u)
}

func originOfURL(u *url.URL) (origin, host string, err error) {
	if u == nil {
		return "", "", errors.New("invalid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", errors.New("unsupported scheme")
	}
	if u.User != nil {
		return "", "", errors.New("credentials in URL are not allowed")
	}
	host, err = NormalizeHost(u.Hostname())
	if err != nil {
		return "", "", err
	}
	port := u.Port()
	if port != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || n <= 0 || n > 65535 {
			return "", "", errors.New("invalid port")
		}
		if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
			port = ""
		}
	}
	h := host
	if strings.Contains(host, ":") {
		h = "[" + host + "]"
	}
	if port != "" {
		h = net.JoinHostPort(host, port)
		if strings.Contains(host, ":") {
			h = "[" + host + "]:" + port
		}
	}
	return scheme + "://" + h, host, nil
}

// TargetOrigin normalizes a URL a vault operation intends to contact and
// rejects ambiguous path forms that different components may interpret
// differently (dot segments, backslashes, control characters).
func TargetOrigin(raw string) (u *url.URL, origin, host string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return nil, "", "", errors.New("invalid URL")
	}
	if strings.ContainsAny(raw, "\r\n\t") {
		return nil, "", "", errors.New("invalid URL")
	}
	u, err = url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, "", "", errors.New("invalid URL")
	}
	origin, host, err = originOfURL(u)
	if err != nil {
		return nil, "", "", err
	}
	escaped := u.EscapedPath()
	if strings.Contains(escaped, "\\") {
		return nil, "", "", errors.New("invalid path")
	}
	decoded, derr := url.PathUnescape(escaped)
	if derr != nil || strings.Contains(decoded, "\\") {
		return nil, "", "", errors.New("invalid path")
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." || seg == "." {
			return nil, "", "", errors.New("ambiguous path segment")
		}
	}
	// Reject encoded path separators that could be decoded by the target.
	if strings.Contains(strings.ToLower(escaped), "%2f") || strings.Contains(strings.ToLower(escaped), "%5c") {
		return nil, "", "", errors.New("encoded path separator")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.TrimSuffix(strings.ToLower(u.Host), ".")
	// Keep the original host but normalized for dialing and comparison.
	if port := u.Port(); port != "" {
		if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
			if strings.Contains(host, ":") {
				u.Host = "[" + host + "]"
			} else {
				u.Host = host
			}
		}
	}
	return u, origin, host, nil
}

// CredentialCookie is one stored cookie component with the attributes that
// constrain where it may be replayed. Unknown attributes remain zero values.
type CredentialCookie struct {
	Name     string     `json:"name"`
	Value    string     `json:"value"`
	Domain   string     `json:"domain,omitempty"`
	Path     string     `json:"path,omitempty"`
	Secure   bool       `json:"secure,omitempty"`
	HTTPOnly bool       `json:"http_only,omitempty"`
	SameSite string     `json:"same_site,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	MaxAge   int        `json:"max_age,omitempty"`
	HostOnly bool       `json:"host_only,omitempty"`
}

// CredentialPayload is the plaintext inside the sealed envelope. It is never
// logged, serialized to an API response or handed to a model.
type CredentialPayload struct {
	Origin           string             `json:"origin"`
	AuthKind         string             `json:"auth_kind"`
	Cookies          []CredentialCookie `json:"cookies,omitempty"`
	Authorization    string             `json:"authorization,omitempty"`
	Headers          map[string]string  `json:"headers,omitempty"`
	ExtractedAt      time.Time          `json:"extracted_at"`
	ExpiresAt        *time.Time         `json:"expires_at,omitempty"`
	HasUnknownExpiry bool               `json:"has_unknown_expiry,omitempty"`
}

// HasMaterial reports whether the payload carries any credential component.
func (p *CredentialPayload) HasMaterial() bool {
	return p != nil && (len(p.Cookies) > 0 || p.Authorization != "" || len(p.Headers) > 0)
}

// CookiePathAllowed reports whether requestPath falls under cookiePath.
func CookiePathAllowed(cookiePath, requestPath string) bool {
	if cookiePath == "" {
		cookiePath = "/"
	}
	if requestPath == "" {
		requestPath = "/"
	}
	if cookiePath == "/" || requestPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(requestPath, cookiePath) {
		return false
	}
	if strings.HasSuffix(cookiePath, "/") {
		return true
	}
	return requestPath[len(cookiePath)] == '/'
}

// CookieAllowed reports whether a stored cookie may be sent to u. Domain and
// secure attributes are enforced in addition to the origin check.
func CookieAllowed(c CredentialCookie, u *url.URL) bool {
	if u == nil || c.Name == "" {
		return false
	}
	if c.Secure && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if c.Domain != "" && !c.HostOnly {
		d := strings.TrimPrefix(strings.ToLower(c.Domain), ".")
		if d == "" {
			return false
		}
		if host != d && !strings.HasSuffix(host, "."+d) {
			return false
		}
	}
	return CookiePathAllowed(c.Path, u.EscapedPath())
}

// DefaultCookiePath computes the RFC 6265 default path for a Set-Cookie
// without a Path attribute.
func DefaultCookiePath(requestPath string) string {
	if requestPath == "" || requestPath[0] != '/' {
		return "/"
	}
	last := strings.LastIndexByte(requestPath, '/')
	if last <= 0 {
		return "/"
	}
	return requestPath[:last]
}

// JWTInfo is the structurally decoded (unverified) content of a JWT. It is
// only used for classification, expiry caps and grouping; the verification
// contract still has to confirm the identity.
type JWTInfo struct {
	Algorithm string
	Issuer    string
	Subject   string
	Audience  []string
	Expires   *time.Time
	NotBefore *time.Time
	IssuedAt  *time.Time
	Claims    map[string]any
}

func numericDate(v any) *time.Time {
	switch n := v.(type) {
	case float64:
		if n <= 0 {
			return nil
		}
		t := time.Unix(int64(n), 0).UTC()
		return &t
	case json.Number:
		f, err := n.Float64()
		if err != nil || f <= 0 {
			return nil
		}
		t := time.Unix(int64(f), 0).UTC()
		return &t
	}
	return nil
}

// ParseJWT validates the structural shape of a JWT (three base64url JSON
// segments with a non-empty algorithm other than "none"). It never validates
// the signature.
func ParseJWT(token string) (JWTInfo, error) {
	var info JWTInfo
	if len(token) < 16 || len(token) > 16384 {
		return info, errors.New("malformed jwt")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return info, errors.New("malformed jwt")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerRaw) > 4096 {
		return info, errors.New("malformed jwt header")
	}
	var header map[string]any
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return info, errors.New("malformed jwt header")
	}
	alg, _ := header["alg"].(string)
	if alg == "" || strings.EqualFold(alg, "none") {
		return info, errors.New("unsupported jwt algorithm")
	}
	info.Algorithm = alg
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payloadRaw) > 16384 {
		return info, errors.New("malformed jwt payload")
	}
	dec := json.NewDecoder(strings.NewReader(string(payloadRaw)))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return info, errors.New("malformed jwt payload")
	}
	info.Claims = claims
	info.Issuer, _ = claims["iss"].(string)
	info.Subject, _ = claims["sub"].(string)
	switch aud := claims["aud"].(type) {
	case string:
		info.Audience = []string{aud}
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok {
				info.Audience = append(info.Audience, s)
			}
		}
	}
	info.Expires = numericDate(claims["exp"])
	info.NotBefore = numericDate(claims["nbf"])
	info.IssuedAt = numericDate(claims["iat"])
	return info, nil
}

// nonReplayableAuthSchemes lists challenge/per-request signature schemes whose
// Authorization header cannot be replayed across different requests or URLs.
var nonReplayableAuthSchemes = map[string]bool{
	"digest":           true,
	"aws4-hmac-sha256": true,
	"sapisidhash":      true,
	"sapisid1phash":    true,
	"sapisid3phash":    true,
	"hoba":             true,
	"negotiate":        true,
	"ntlm":             true,
	"mutual":           true,
	"scram-sha-1":      true,
	"scram-sha-256":    true,
	"vapid":            true,
	"dpop":             true,
	"gnap":             true,
	"oauth1":           true,
}

func validAuthSchemeName(scheme string) bool {
	if len(scheme) < 2 || len(scheme) > 48 {
		return false
	}
	for i, r := range scheme {
		if i == 0 && !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// AuthorizationCredential accepts a well-formed Authorization value carrying a
// replayable credential scheme (standard Bearer/Token/Basic/ApiKey/OAuth or
// custom opaque token schemes such as GitHub-Bearer), while rejecting
// per-request signature/challenge schemes such as Digest, AWS4-HMAC-SHA256,
// SAPISIDHASH, or NTLM. The returned scheme is lower-case.
func AuthorizationCredential(value string) (scheme, token string, ok bool) {
	value = strings.TrimSpace(value)
	scheme, token, ok = strings.Cut(value, " ")
	if !ok {
		return "", "", false
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	token = strings.TrimSpace(token)
	if !validAuthSchemeName(scheme) || nonReplayableAuthSchemes[scheme] {
		return "", "", false
	}
	if token == "" || strings.ContainsAny(token, "\t\r\n") {
		return "", "", false
	}
	switch scheme {
	case "bearer", "github-bearer", "token", "apikey", "api-key", "basic", "oauth", "oauth2", "pat", "jwt":
		return scheme, token, true
	}
	// Accept custom opaque-token schemes (single whitespace-free credential,
	// not key=value signature parameter lists like Digest/AWS4/OAuth1).
	if len(token) >= 8 && !strings.ContainsAny(token, " ,") && !strings.Contains(token, "=") {
		return scheme, token, true
	}
	return "", "", false
}

// BearerToken extracts the credential from an Authorization value when it
// uses Bearer or a Bearer-compatible token scheme (e.g. GitHub-Bearer).
func BearerToken(authorization string) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authorization), " ")
	if !ok || (!strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, "GitHub-Bearer")) {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

// defaultNoiseCookies lists well-known analytics, telemetry, marketing/UTM,
// CSRF, consent, and UI preference cookies that never authenticate a session
// on their own.
var defaultNoiseCookies = map[string]bool{
	// Analytics & marketing
	"_ga": true, "_gid": true, "_gat": true, "_gcl_au": true, "_gcl_aw": true, "_gcl_dc": true,
	"_fbp": true, "_fbc": true, "_clck": true, "_clsk": true, "_octo": true,
	"__utma": true, "__utmb": true, "__utmc": true, "__utmt": true, "__utmz": true,
	"install_utm": true, "_ym_uid": true, "_ym_d": true, "_ym_isad": true,
	"_uetsid": true, "_uetvid": true, "ajs_anonymous_id": true, "ajs_user_id": true,
	// CSRF & anti-XSRF
	"csrf": true, "csrf_token": true, "_csrf": true, "xsrf-token": true, "xsrf_token": true,
	"csrftoken": true, "__requestverificationtoken": true,
	// UI preferences, locale, consent & telemetry hints
	"theme": true, "lang": true, "locale": true, "i18n": true,
	"consent": true, "cookieconsent": true, "cookie_consent": true,
	"preferences": true, "timezone": true, "tz": true,
	"color_mode": true, "preferred_color_mode": true, "cpu_bucket": true,
	"ui_eligible": true, "logged_in": true, "dotcom_user": true,
	"has_recent_activity": true, "last_write_ms": true, "__host-ghlw": true,
	"search_samesite": true, "otz": true, "aec": true, "socs": true,
}

// IsNoiseCookie reports whether cookie name is a known analytics, marketing,
// CSRF, or UI-preference noise cookie that should be excluded from vault
// credential extraction.
func IsNoiseCookie(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	if defaultNoiseCookies[n] {
		return true
	}
	for _, prefix := range []string{
		"_ga_", "__utm", "utm_", "_hj", "_ym_", "_dd_s", "_pk_id", "_pk_ses",
		"amplitude_id", "intercom-device-id",
	} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return strings.HasSuffix(n, "_utm")
}

// volatileCookies lists auxiliary cookies that sites rotate on every response
// (flash state, anti-hijacking counters, load-balancer stickiness, bot-check
// tokens). They are preserved in the sealed cookie jar when accompanied by a
// real session cookie, but are excluded from stable session-identity anchors
// and never trigger version-thrashing or standalone unauthenticated capture.
var volatileCookies = map[string]bool{
	"_gh_sess":         true,
	"sidcc":            true,
	"__secure-1psidcc": true,
	"__secure-3psidcc": true,
	"__secure-1psidts": true,
	"__secure-3psidts": true,
	"__cf_bm":          true,
	"cf_clearance":     true,
	"awsalb":           true,
	"awsalbcors":       true,
}

// IsVolatileCookie reports whether name is a known high-frequency rolling
// auxiliary cookie rather than a stable session identifier.
func IsVolatileCookie(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if volatileCookies[n] {
		return true
	}
	return strings.HasPrefix(n, "bigipserver")
}

// IdentityKey groups rotated material of the same session. A JWT with a
// stable issuer and subject yields a grouping key; opaque material yields "".
func IdentityKey(kind string, info *JWTInfo) string {
	if kind != AuthJWT || info == nil || info.Subject == "" {
		return ""
	}
	return fmt.Sprintf("jwt:%s|%s", info.Issuer, info.Subject)
}

// VerificationResult is the outcome of a contract verification request.
type VerificationResult struct {
	Passed           bool
	State            string // verified | stale | invalid | expired | unchanged
	Reason           string
	ActorRef         string
	IdentityMismatch bool
	SessionCleared   bool
	ExpiresAt        *time.Time
	EarliestExpiry   *time.Time
	VerifiedAt       time.Time
	EvidenceUntil    *time.Time
}

// HeaderDenied reports whether name is a credential-bearing header that a
// managed request may never override.
func HeaderDenied(name string, configured []string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "cookie", "authorization", "proxy-authorization", "host", "content-length",
		"connection", "transfer-encoding", "upgrade", "x-artex-auth":
		return true
	}
	for _, c := range configured {
		if strings.EqualFold(strings.TrimSpace(c), n) {
			return true
		}
	}
	return false
}

// ParseAuthHeaders splits a comma-separated list of configured header names.
func ParseAuthHeaders(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if http.CanonicalHeaderKey(name) != name && http.CanonicalHeaderKey(name) != "" {
			name = http.CanonicalHeaderKey(name)
		}
		out = append(out, name)
	}
	return out
}

// ParseIgnoreCookies splits a comma-separated ignore list into lower-case names.
func ParseIgnoreCookies(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name != "" {
			out[name] = true
		}
	}
	return out
}

// ValidateAuthHeaderName checks a header name configured for extraction.
func ValidateAuthHeaderName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || (r == '_' && i > 0)) {
			return false
		}
	}
	return true
}

// Denylist match kinds for traffic credential capture suppression.
const (
	DenyDomain    = "domain"     // matches host and all subdomains (*.host)
	DenySubdomain = "subdomain"  // matches subdomains only (*.host)
	DenyExactHost = "exact_host" // matches exact normalized host or IP only
	DenyOrigin    = "origin"     // matches exact normalized scheme://host[:port]
	DenyCIDR      = "cidr"       // matches literal IP hosts inside CIDR prefix
)

// DenylistRule is one compiled capture exclusion rule.
type DenylistRule struct {
	Pattern    string
	MatchKind  string
	Normalized string
}

// ParseDenylistPattern validates and normalizes an operator capture-denylist
// pattern. Bare domains exclude the domain and all of its subdomains unless
// exactHost is true; leading "*." or "." excludes subdomains only; full
// origins exclude only that exact scheme/host/port; CIDRs exclude matching IPs.
func ParseDenylistPattern(raw string, exactHost bool) (matchKind, normalized, display string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 {
		return "", "", "", errors.New("invalid denylist pattern")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return "", "", "", errors.New("invalid denylist pattern")
		}
	}
	if strings.Contains(raw, "://") {
		if exactHost {
			return "", "", "", errors.New("exact_host cannot be combined with a full origin")
		}
		origin, _, err := NormalizeOrigin(raw)
		if err != nil {
			return "", "", "", errors.New("invalid denylist origin")
		}
		return DenyOrigin, origin, origin, nil
	}
	if strings.Contains(raw, "/") {
		if exactHost {
			return "", "", "", errors.New("exact_host cannot be combined with a CIDR")
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", "", "", errors.New("invalid denylist CIDR")
		}
		canon := p.Masked().String()
		return DenyCIDR, canon, canon, nil
	}
	if strings.HasPrefix(raw, "*.") || strings.HasPrefix(raw, ".") {
		if exactHost {
			return "", "", "", errors.New("exact_host cannot be combined with a wildcard subdomain")
		}
		base := strings.TrimPrefix(strings.TrimPrefix(raw, "*."), ".")
		if base == "" || strings.Contains(base, "*") {
			return "", "", "", errors.New("invalid denylist subdomain")
		}
		h, err := NormalizeHost(base)
		if err != nil || net.ParseIP(h) != nil {
			return "", "", "", errors.New("invalid denylist subdomain")
		}
		return DenySubdomain, h, "*." + h, nil
	}
	if strings.Contains(raw, "*") {
		return "", "", "", errors.New("wildcards are only supported as a leading '*.' prefix")
	}
	// Bare host or IP (reject host:port without scheme so port rules stay unambiguous).
	if h, p, serr := net.SplitHostPort(raw); serr == nil && h != "" && p != "" {
		if ip := net.ParseIP(raw); ip == nil {
			return "", "", "", errors.New("include scheme (http:// or https://) when specifying a port")
		}
	}
	h, err := NormalizeHost(raw)
	if err != nil {
		return "", "", "", errors.New("invalid denylist host")
	}
	if net.ParseIP(h) != nil || exactHost {
		return DenyExactHost, h, h, nil
	}
	return DenyDomain, h, h, nil
}

// DenylistRuleMatches reports whether a single denylist rule matches the
// normalized (origin, host) pair.
func DenylistRuleMatches(matchKind, normalized, origin, host string) bool {
	if normalized == "" || host == "" {
		return false
	}
	switch matchKind {
	case DenyOrigin:
		return origin != "" && origin == normalized
	case DenyExactHost:
		return host == normalized
	case DenyDomain:
		return host == normalized || strings.HasSuffix(host, "."+normalized)
	case DenySubdomain:
		return host != normalized && strings.HasSuffix(host, "."+normalized)
	case DenyCIDR:
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return false
		}
		pfx, err := netip.ParsePrefix(normalized)
		if err != nil {
			return false
		}
		return pfx.Contains(ip.Unmap())
	}
	return false
}

// DenylistMatches reports whether any rule in rules excludes (origin, host).
func DenylistMatches(rules []DenylistRule, origin, host string) bool {
	for _, r := range rules {
		if DenylistRuleMatches(r.MatchKind, r.Normalized, origin, host) {
			return true
		}
	}
	return false
}
