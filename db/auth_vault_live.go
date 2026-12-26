package db

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/google/uuid"
)

// credentialEnvelope is the plaintext sealed inside auth_vault_versions.sealed_ref
// for live entries. The row-bound AAD and the Binding string both authenticate
// which entry/version this material belongs to.
type credentialEnvelope struct {
	Binding string               `json:"binding"`
	Payload av.CredentialPayload `json:"payload"`
}

// inspectLive opens and validates a live credential envelope. It records only
// presence and the earliest deadline on the entry; payload contents never leave
// this function or enter logs.
func inspectLive(e *av.Entry, versionID, sealed string) {
	e.Present = false
	e.Proof = av.Evidence{State: "unknown"}
	if sealed == "" {
		return
	}
	box := activeSecretBox.Load()
	if box == nil {
		return
	}
	plain, err := box.openCredential(vaultMarkerRow{versionID, e.ID, e.Version}, sealed)
	if err != nil {
		return
	}
	var env credentialEnvelope
	if json.Unmarshal([]byte(plain), &env) != nil || env.Binding != vaultMarker(*e) || !env.Payload.HasMaterial() {
		return
	}
	if env.Payload.Origin != e.Origin || env.Payload.AuthKind != e.AuthKind {
		return
	}
	e.Present = true
	until := av.Earliest(e.Expires, e.RetainUntil)
	if e.LoginUntil != nil && e.LoginUntil.Before(until) {
		until = *e.LoginUntil
	}
	// Proof.State mirrors the verified evidence the original fixture supplies
	// through its issuer. Whether the entry is usable is decided by state and
	// deadlines in Project/Decide.
	e.Proof = av.Evidence{State: "verified", Until: until}
}

func sortedHeaderKeys(h map[string]string) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return strings.ToLower(keys[i]) < strings.ToLower(keys[j]) })
	return keys
}

// credentialFingerprint computes the irreversible HMAC fingerprint over the
// secret material only (not timestamps or attributes), so repeated observations
// of the same credential deduplicate while a changed value rotates.
func (b *secretBox) credentialFingerprint(p av.CredentialPayload) (string, error) {
	if b == nil || len(b.vaultFingerprintKey) == 0 {
		return "", errNoSecretKey
	}
	var sb strings.Builder
	sb.WriteString(p.Origin)
	sb.WriteByte('\n')
	sb.WriteString(p.AuthKind)
	sb.WriteByte('\n')
	cookies := append([]av.CredentialCookie(nil), p.Cookies...)
	sort.Slice(cookies, func(i, j int) bool {
		if cookies[i].Name != cookies[j].Name {
			return cookies[i].Name < cookies[j].Name
		}
		return cookies[i].Value < cookies[j].Value
	})
	for _, c := range cookies {
		sb.WriteString(c.Name)
		sb.WriteByte('=')
		sb.WriteString(c.Value)
		sb.WriteByte('\n')
	}
	sb.WriteString(p.Authorization)
	sb.WriteByte('\n')
	for _, k := range sortedHeaderKeys(p.Headers) {
		sb.WriteString(strings.ToLower(k))
		sb.WriteByte(':')
		sb.WriteString(p.Headers[k])
		sb.WriteByte('\n')
	}
	mac := hmac.New(sha256.New, b.vaultFingerprintKey)
	_, _ = mac.Write([]byte(sb.String()))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// cookieAnchorHMAC computes an irreversible server-keyed digest of one cookie
// name=value pair scoped to origin so session merging and logout invalidation
// can match active entries in SQL without storing plaintext values.
func (b *secretBox) cookieAnchorHMAC(origin, name, value string) (string, error) {
	if b == nil || len(b.vaultFingerprintKey) == 0 {
		return "", errNoSecretKey
	}
	mac := hmac.New(sha256.New, b.vaultFingerprintKey)
	_, _ = mac.Write([]byte("cookie\n"))
	_, _ = mac.Write([]byte(origin))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(name))
	_, _ = mac.Write([]byte("="))
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VaultCookieAnchor is an irreversible digest of one cookie component used for
// session deduplication and logout/401 invalidation matching.
type VaultCookieAnchor struct {
	Name      string
	ValueHMAC string
	Volatile  bool
}

// VaultCookieAnchorHMAC computes the server-keyed digest for a single cookie.
func VaultCookieAnchorHMAC(origin, name, value string) (string, error) {
	box := activeSecretBox.Load()
	if box == nil {
		return "", errNoSecretKey
	}
	return box.cookieAnchorHMAC(origin, name, value)
}

// VaultFingerprint computes the current server-keyed fingerprint of a payload.
func VaultFingerprint(p av.CredentialPayload) (string, error) {
	box := activeSecretBox.Load()
	if box == nil {
		return "", errNoSecretKey
	}
	return box.credentialFingerprint(p)
}

// CredentialIdentityKey derives a grouping key for rotated material.
func CredentialIdentityKey(p av.CredentialPayload) string {
	if p.AuthKind != av.AuthJWT {
		return ""
	}
	token, ok := av.BearerToken(p.Authorization)
	if !ok {
		return ""
	}
	info, err := av.ParseJWT(token)
	if err != nil {
		return ""
	}
	return av.IdentityKey(av.AuthJWT, &info)
}

// credentialExpiry computes the earliest known deadline and whether any
// required component has an unknown lifetime. A credential already expired or
// deleted at `at` is skipped.
func credentialExpiry(p av.CredentialPayload, at time.Time) (expires time.Time, known *time.Time, unknown, expired bool) {
	cap := at.Add(av.LiveLifetime)
	var earliest time.Time
	have := false
	record := func(t time.Time) {
		if !have || t.Before(earliest) {
			earliest = t
			have = true
		}
	}
	for _, c := range p.Cookies {
		if c.MaxAge < 0 {
			expired = true
			return
		}
		switch {
		case c.MaxAge > 0:
			record(at.Add(time.Duration(c.MaxAge) * time.Second))
		case c.Expires != nil && !c.Expires.IsZero():
			if !at.Before(*c.Expires) {
				expired = true
				return
			}
			record(*c.Expires)
		default:
			unknown = true
		}
	}
	if p.Authorization != "" {
		if token, ok := av.BearerToken(p.Authorization); ok {
			if info, err := av.ParseJWT(token); err == nil {
				if info.Expires != nil {
					if !at.Before(*info.Expires) {
						expired = true
						return
					}
					record(*info.Expires)
				} else if info.NotBefore != nil && at.Before(*info.NotBefore) {
					unknown = true
				} else {
					unknown = true
				}
			} else if p.AuthKind == av.AuthJWT {
				// A structurally invalid JWT is never ingested as usable.
				expired = true
				return
			} else {
				unknown = true
			}
		} else {
			unknown = true
		}
	}
	for range p.Headers {
		unknown = true
	}
	if !have {
		unknown = true
		expires = cap
	} else {
		expires = av.Earliest(earliest, cap)
		known = &earliest
	}
	if !expires.After(at) {
		expired = true
	}
	return expires, known, unknown, expired
}

// VaultIngestInput describes one extracted credential to store.
type VaultIngestInput struct {
	Owner                 int64
	Origin, Host          string
	AuthKind              string
	Mode                  string // "" defaults to reusable; task_only requires SourceTaskID
	SourceTaskID          int64
	SourceRef             string
	ActorRef              string
	AutoActivate          bool
	Payload               av.CredentialPayload
	ExtractedAt           time.Time
	SupersedesFingerprint string
}

// VaultIngestResult reports what ingestion did.
type VaultIngestResult struct {
	EntryID   string
	Version   int64
	Action    string // created | rotated | refreshed | deduplicated | ignored
	State     string
	ExpiresAt time.Time
}

func sealLiveEnvelope(box *secretBox, versionID, entryID string, version, owner int64, mode string, sourceTask int64, expires, retain time.Time, payload av.CredentialPayload) (string, error) {
	e := av.Entry{ID: entryID, Version: version, Owner: owner, Mode: mode, Source: sourceTask,
		Expires: expires.UTC().Truncate(time.Microsecond), RetainUntil: retain.UTC().Truncate(time.Microsecond)}
	binding := vaultMarker(e)
	raw, err := json.Marshal(credentialEnvelope{Binding: binding, Payload: payload})
	if err != nil {
		return "", err
	}
	row := vaultMarkerRow{id: versionID, entry: entryID, version: version}
	return box.sealCredential(row, string(raw))
}

func recordEntryFingerprint(ctx context.Context, tx *sql.Tx, owner int64, origin, fp, entryID string, version int64) error {
	if owner <= 0 || origin == "" || fp == "" || entryID == "" || version <= 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO auth_vault_entry_fingerprints(owner_user_id,origin,fingerprint,entry_id,material_version)
 VALUES($1,$2,$3,$4,$5)
 ON CONFLICT (owner_user_id,origin,fingerprint) DO UPDATE
 SET material_version=GREATEST(auth_vault_entry_fingerprints.material_version,EXCLUDED.material_version)
 WHERE auth_vault_entry_fingerprints.entry_id=EXCLUDED.entry_id`, owner, origin, fp, entryID, version)
	return err
}

func replaceCookieAnchors(ctx context.Context, tx *sql.Tx, box *secretBox, entryID string, owner int64, origin string, cookies []av.CredentialCookie) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_vault_cookie_anchors WHERE entry_id=$1`, entryID); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, c := range cookies {
		if c.Name == "" || c.Value == "" || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		digest, err := box.cookieAnchorHMAC(origin, c.Name, c.Value)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_vault_cookie_anchors(entry_id,owner_user_id,origin,cookie_name,value_hmac,is_volatile)
 VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT (entry_id,cookie_name) DO UPDATE SET value_hmac=EXCLUDED.value_hmac,is_volatile=EXCLUDED.is_volatile`,
			entryID, owner, origin, c.Name, digest, av.IsVolatileCookie(c.Name)); err != nil {
			return err
		}
	}
	return nil
}

func stringMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func cookieHasRichAttrs(c av.CredentialCookie) bool {
	return c.Domain != "" || c.Secure || c.HTTPOnly || c.SameSite != "" || c.MaxAge > 0 || (c.Expires != nil && !c.Expires.IsZero()) || (c.Path != "" && c.Path != "/")
}

func mergeCookiePayloads(existing, incoming av.CredentialPayload) (merged av.CredentialPayload, stableSame, stableDiff, volatileDiff int) {
	exMap := make(map[string]av.CredentialCookie, len(existing.Cookies))
	for _, c := range existing.Cookies {
		exMap[c.Name] = c
	}
	incMap := make(map[string]av.CredentialCookie, len(incoming.Cookies))
	for _, c := range incoming.Cookies {
		incMap[c.Name] = c
	}
	for name, inc := range incMap {
		ex, ok := exMap[name]
		if !ok {
			continue
		}
		vol := av.IsVolatileCookie(name)
		if ex.Value == inc.Value {
			if !vol {
				stableSame++
			}
		} else {
			if vol {
				volatileDiff++
			} else {
				stableDiff++
			}
		}
	}
	// Preserve richer existing cookies (e.g., from a full same-site request
	// when a narrower SameSite=None subset arrives) and overlay refreshed values.
	combined := make(map[string]av.CredentialCookie, len(exMap)+len(incMap))
	for k, c := range exMap {
		combined[k] = c
	}
	for name, inc := range incMap {
		if ex, ok := combined[name]; ok {
			if ex.Value == inc.Value {
				if cookieHasRichAttrs(inc) || !cookieHasRichAttrs(ex) {
					combined[name] = inc
				}
			} else {
				next := inc
				if !cookieHasRichAttrs(next) && cookieHasRichAttrs(ex) {
					next.Domain = ex.Domain
					next.Path = ex.Path
					next.Secure = ex.Secure
					next.HTTPOnly = ex.HTTPOnly
					next.SameSite = ex.SameSite
					next.HostOnly = ex.HostOnly
				}
				combined[name] = next
			}
		} else {
			combined[name] = inc
		}
	}
	cookies := make([]av.CredentialCookie, 0, len(combined))
	for _, c := range combined {
		cookies = append(cookies, c)
	}
	sort.Slice(cookies, func(i, j int) bool {
		if cookies[i].Name != cookies[j].Name {
			return cookies[i].Name < cookies[j].Name
		}
		return cookies[i].Value < cookies[j].Value
	})
	merged = incoming
	merged.Cookies = cookies
	if merged.Authorization == "" && existing.Authorization != "" {
		merged.Authorization = existing.Authorization
	}
	if len(merged.Headers) == 0 && len(existing.Headers) > 0 {
		merged.Headers = make(map[string]string, len(existing.Headers))
		for k, v := range existing.Headers {
			merged.Headers[k] = v
		}
	}
	return merged, stableSame, stableDiff, volatileDiff
}

type activeVaultCandidate struct {
	entryID       string
	versionID     string
	version       int64
	owner         int64
	source        int64
	mode          string
	state         string
	authKind      string
	fingerprint   string
	expires       time.Time
	retainUntil   time.Time
	sealedRef     string
	supersedeVer  int64
	matchedBySup  bool
	matchedByID   bool
	matchedAnchor bool
}

func openCandidatePayload(box *secretBox, c activeVaultCandidate) (av.CredentialPayload, bool) {
	if c.sealedRef == "" || box == nil {
		return av.CredentialPayload{}, false
	}
	plain, err := box.openCredential(vaultMarkerRow{id: c.versionID, entry: c.entryID, version: c.version}, c.sealedRef)
	if err != nil {
		return av.CredentialPayload{}, false
	}
	var env credentialEnvelope
	if err := json.Unmarshal([]byte(plain), &env); err != nil || !env.Payload.HasMaterial() {
		return av.CredentialPayload{}, false
	}
	return env.Payload, true
}

// IngestVaultCredential stores (or deduplicates/refreshes/rotates) one live
// credential inside the caller's transaction. All lookups are serialized per
// origin with a transaction-scoped advisory lock.
func (d *DB) IngestVaultCredential(ctx context.Context, tx *sql.Tx, in VaultIngestInput) (VaultIngestResult, error) {
	var out VaultIngestResult
	if in.Owner <= 0 || in.Origin == "" || in.Host == "" || !in.Payload.HasMaterial() {
		return out, errors.New("invalid vault ingest input")
	}
	box := activeSecretBox.Load()
	if box == nil {
		return out, errNoSecretKey
	}
	at := in.ExtractedAt.UTC().Truncate(time.Microsecond)
	if at.IsZero() {
		at = time.Now().UTC().Truncate(time.Microsecond)
	}
	mode := in.Mode
	if mode == "" {
		mode = "reusable"
	}
	if mode != "reusable" && mode != "task_only" {
		return out, errors.New("unsupported custody mode")
	}
	if mode == "task_only" && in.SourceTaskID <= 0 {
		return out, errors.New("task_only extraction requires a source task")
	}
	p := in.Payload
	p.Origin, p.AuthKind = in.Origin, in.AuthKind
	p.ExtractedAt = at
	expires, known, unknown, expired := credentialExpiry(p, at)
	expires = expires.UTC().Truncate(time.Microsecond)
	if expired {
		// Material that is already dead or deleted is never stored. Clean up
		// any zero-volume artifacts the parser may have produced.
		return VaultIngestResult{Action: "ignored"}, nil
	}
	p.ExpiresAt, p.HasUnknownExpiry = known, unknown
	fingerprint, err := box.credentialFingerprint(p)
	if err != nil {
		return out, err
	}
	identityKey := CredentialIdentityKey(p)
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('vault-origin:'||($1::bigint)::text||':'||$2,0))`, in.Owner, in.Origin); err != nil {
		return out, err
	}

	// 1. Exact or historical fingerprint lookup: duplicate observations never
	// extend any deadline, terminated material is never revived, and a late
	// out-of-order concurrent snapshot never forks or rolls back a newer entry.
	var existingID, existingState, existingFP string
	var existingVersion int64
	var existingRevoked bool
	err = tx.QueryRowContext(ctx, `SELECT e.id::text,v.version,v.state,v.revoked_at IS NOT NULL,e.fingerprint
 FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 WHERE e.owner_user_id=$1 AND e.origin=$2 AND e.source_kind IN ('proxy','manual')
   AND (e.fingerprint=$3 OR EXISTS(
     SELECT 1 FROM auth_vault_entry_fingerprints fp
     WHERE fp.owner_user_id=$1 AND fp.origin=$2 AND fp.fingerprint=$3 AND fp.entry_id=e.id
   ))
 ORDER BY (e.fingerprint=$3) DESC, e.id LIMIT 1`, in.Owner, in.Origin, fingerprint).
		Scan(&existingID, &existingVersion, &existingState, &existingRevoked, &existingFP)
	if err == nil {
		if existingRevoked || (existingState != "pending" && existingState != "verified" && existingState != "stale" && existingState != "suspended") {
			return VaultIngestResult{EntryID: existingID, Version: existingVersion, State: existingState, Action: "ignored"}, nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE auth_vault_entries SET last_seen_at=GREATEST(COALESCE(last_seen_at,$2),$2),
   source_ref=CASE WHEN $3<>'' AND $4 THEN $3 ELSE source_ref END WHERE id=$1`, existingID, at, in.SourceRef, existingFP == fingerprint); err != nil {
			return out, err
		}
		if in.SupersedesFingerprint != "" && in.SupersedesFingerprint != fingerprint {
			if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, in.SupersedesFingerprint, existingID, existingVersion); err != nil {
				return out, err
			}
		}
		return VaultIngestResult{EntryID: existingID, Version: existingVersion, State: existingState, Action: "deduplicated"}, nil
	}
	if err != sql.ErrNoRows {
		return out, err
	}

	// 2. Locate an existing active entry belonging to the same logical session:
	//    (a) SupersedesFingerprint (current OR historical burst fingerprint)
	//    (b) JWT identityKey (issuer|subject)
	//    (c) Stable (non-volatile) cookie anchor overlap with zero stable conflicts
	const candCols = `e.id::text,v.id::text,v.version,e.owner_user_id,COALESCE(e.source_task_id,0),
 e.custody_mode,v.state,e.auth_kind,e.fingerprint,v.credential_expires_at,v.retain_until,COALESCE(v.sealed_ref,'')`

	var cand *activeVaultCandidate
	var candPayload av.CredentialPayload
	var stableSame, stableDiff, volatileDiff int

	scanCand := func(row *sql.Row, extra ...any) (*activeVaultCandidate, error) {
		var c activeVaultCandidate
		dest := []any{&c.entryID, &c.versionID, &c.version, &c.owner, &c.source, &c.mode, &c.state, &c.authKind, &c.fingerprint, &c.expires, &c.retainUntil, &c.sealedRef}
		dest = append(dest, extra...)
		if err := row.Scan(dest...); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil
			}
			return nil, err
		}
		return &c, nil
	}

	if in.SupersedesFingerprint != "" && in.SupersedesFingerprint != fingerprint {
		var supVer int64
		c, err := scanCand(tx.QueryRowContext(ctx, `SELECT `+candCols+`,
 COALESCE((SELECT fp.material_version FROM auth_vault_entry_fingerprints fp
   WHERE fp.owner_user_id=$1 AND fp.origin=$2 AND fp.fingerprint=$3 AND fp.entry_id=e.id), v.version)
 FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 WHERE e.owner_user_id=$1 AND e.origin=$2 AND e.source_kind IN ('proxy','manual')
   AND v.revoked_at IS NULL AND v.state IN ('pending','verified','stale','suspended')
   AND (e.fingerprint=$3 OR EXISTS(
     SELECT 1 FROM auth_vault_entry_fingerprints fp
     WHERE fp.owner_user_id=$1 AND fp.origin=$2 AND fp.fingerprint=$3 AND fp.entry_id=e.id
   ))
 ORDER BY (e.fingerprint=$3) DESC, e.id LIMIT 1 FOR UPDATE OF e,v`, in.Owner, in.Origin, in.SupersedesFingerprint), &supVer)
		if err != nil {
			return out, err
		}
		if c != nil {
			c.supersedeVer = supVer
			c.matchedBySup = true
			cand = c
		}
	}

	if cand == nil && identityKey != "" {
		c, err := scanCand(tx.QueryRowContext(ctx, `SELECT `+candCols+`
 FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 WHERE e.owner_user_id=$1 AND e.origin=$2 AND e.identity_key=$3 AND e.auth_kind=$4
   AND e.source_kind IN ('proxy','manual') AND v.revoked_at IS NULL
   AND v.state IN ('pending','verified','stale','suspended')
 ORDER BY e.id LIMIT 1 FOR UPDATE OF e,v`, in.Owner, in.Origin, identityKey, in.AuthKind))
		if err != nil {
			return out, err
		}
		if c != nil {
			c.matchedByID = true
			cand = c
		}
	}

	if cand == nil && len(p.Cookies) > 0 && (in.AuthKind == av.AuthCookie || in.AuthKind == av.AuthComposite) {
		var anchorNames, anchorHMACs []string
		for _, c := range p.Cookies {
			if c.Name == "" || c.Value == "" || av.IsVolatileCookie(c.Name) {
				continue
			}
			h, herr := box.cookieAnchorHMAC(in.Origin, c.Name, c.Value)
			if herr != nil {
				return out, herr
			}
			anchorNames = append(anchorNames, c.Name)
			anchorHMACs = append(anchorHMACs, h)
		}
		if len(anchorNames) > 0 {
			rows, err := tx.QueryContext(ctx, `WITH matched AS (
 SELECT a.entry_id, count(*) AS hits
 FROM auth_vault_cookie_anchors a
 JOIN unnest($4::text[], $5::text[]) AS q(cname, vh)
   ON a.cookie_name=q.cname AND a.value_hmac=q.vh
 WHERE a.owner_user_id=$1 AND a.origin=$2 AND NOT a.is_volatile
 GROUP BY a.entry_id
)
SELECT `+candCols+`
FROM matched m
JOIN auth_vault_entries e ON e.id=m.entry_id
JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
WHERE e.owner_user_id=$1 AND e.origin=$2 AND e.auth_kind=$3
  AND e.source_kind IN ('proxy','manual') AND v.revoked_at IS NULL
  AND v.state IN ('pending','verified','stale','suspended')
ORDER BY m.hits DESC, e.last_seen_at DESC NULLS LAST, e.id
LIMIT 5 FOR UPDATE OF e,v`, in.Owner, in.Origin, in.AuthKind, anchorNames, anchorHMACs)
			if err != nil {
				return out, err
			}
			var candidates []activeVaultCandidate
			for rows.Next() {
				var c activeVaultCandidate
				if err := rows.Scan(&c.entryID, &c.versionID, &c.version, &c.owner, &c.source, &c.mode, &c.state, &c.authKind, &c.fingerprint, &c.expires, &c.retainUntil, &c.sealedRef); err != nil {
					rows.Close()
					return out, err
				}
				candidates = append(candidates, c)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return out, err
			}
			rows.Close()
			for i := range candidates {
				existingP, ok := openCandidatePayload(box, candidates[i])
				if !ok {
					continue
				}
				if existingP.Authorization != p.Authorization || !stringMapsEqual(existingP.Headers, p.Headers) {
					continue
				}
				_, sSame, sDiff, vDiff := mergeCookiePayloads(existingP, p)
				// Strict multi-account separation: never merge across any
				// conflicting non-volatile cookie value.
				if sSame >= 1 && sDiff == 0 {
					c := candidates[i]
					c.matchedAnchor = true
					cand = &c
					candPayload = existingP
					stableSame, stableDiff, volatileDiff = sSame, sDiff, vDiff
					break
				}
			}
		}
	}

	// 3. Merge, refresh in-place, or rotate the matched entry.
	if cand != nil {
		merged := p
		hasExisting := false
		if cand.matchedAnchor {
			hasExisting = true
		} else if existingP, ok := openCandidatePayload(box, *cand); ok {
			candPayload = existingP
			hasExisting = true
		}
		if hasExisting && (len(candPayload.Cookies) > 0 || len(p.Cookies) > 0) {
			merged, stableSame, stableDiff, volatileDiff = mergeCookiePayloads(candPayload, p)
			merged.Origin = in.Origin
			merged.AuthKind = in.AuthKind
			if len(merged.Cookies) > 0 && (merged.Authorization != "" || len(merged.Headers) > 0) {
				merged.AuthKind = av.AuthComposite
			}
			merged.ExtractedAt = at
			mExp, mKnown, mUnknown, mExpired := credentialExpiry(merged, at)
			if !mExpired {
				expires = mExp.UTC().Truncate(time.Microsecond)
				merged.ExpiresAt, merged.HasUnknownExpiry = mKnown, mUnknown
			}
		}
		mergedFP, err := box.credentialFingerprint(merged)
		if err != nil {
			return out, err
		}
		// Strict subset or no net change after preserving richer existing cookies:
		// record the incoming fingerprint so subsequent identical subset requests
		// short-circuit in step 1 without decrypting.
		if mergedFP == cand.fingerprint {
			if _, err := tx.ExecContext(ctx, `UPDATE auth_vault_entries SET last_seen_at=GREATEST(COALESCE(last_seen_at,$2),$2) WHERE id=$1`, cand.entryID, at); err != nil {
				return out, err
			}
			if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, fingerprint, cand.entryID, cand.version); err != nil {
				return out, err
			}
			if in.SupersedesFingerprint != "" {
				if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, in.SupersedesFingerprint, cand.entryID, cand.version); err != nil {
					return out, err
				}
			}
			return VaultIngestResult{EntryID: cand.entryID, Version: cand.version, State: cand.state, Action: "deduplicated"}, nil
		}

		// Lease-friendly in-place refresh when the core session identity is
		// unchanged (only volatile rolling cookies updated, additive cookies
		// learned, or a concurrent sibling of an already-rotated burst arrived).
		sameAuthCore := hasExisting &&
			cand.authKind == merged.AuthKind &&
			candPayload.Authorization == merged.Authorization &&
			stringMapsEqual(candPayload.Headers, merged.Headers)
		concurrentStaleBurst := cand.matchedBySup && cand.supersedeVer > 0 && cand.supersedeVer < cand.version && stableSame >= 1
		volatileOrAdditiveOnly := stableDiff == 0 && (volatileDiff > 0 || len(merged.Cookies) > len(candPayload.Cookies))
		if sameAuthCore && (volatileOrAdditiveOnly || concurrentStaleBurst) {
			sealed, err := sealLiveEnvelope(box, cand.versionID, cand.entryID, cand.version, cand.owner, cand.mode, cand.source, cand.expires, cand.retainUntil, merged)
			if err != nil {
				return out, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE auth_vault_versions SET sealed_ref=$2
 WHERE id=$1 AND revoked_at IS NULL`, cand.versionID, sealed); err != nil {
				return out, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE auth_vault_entries SET fingerprint=$2,
   last_seen_at=GREATEST(COALESCE(last_seen_at,$3),$3),
   source_ref=CASE WHEN $4<>'' THEN $4 ELSE source_ref END
 WHERE id=$1`, cand.entryID, mergedFP, at, in.SourceRef); err != nil {
				return out, err
			}
			if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, mergedFP, cand.entryID, cand.version); err != nil {
				return out, err
			}
			if fingerprint != mergedFP {
				if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, fingerprint, cand.entryID, cand.version); err != nil {
					return out, err
				}
			}
			if in.SupersedesFingerprint != "" {
				if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, in.SupersedesFingerprint, cand.entryID, cand.version); err != nil {
					return out, err
				}
			}
			if err := replaceCookieAnchors(ctx, tx, box, cand.entryID, in.Owner, in.Origin, merged.Cookies); err != nil {
				return out, err
			}
			return VaultIngestResult{EntryID: cand.entryID, Version: cand.version, State: cand.state, Action: "refreshed", ExpiresAt: cand.expires}, nil
		}

		// Primary credential rotation: supersede old version (closing active
		// leases/bindings via trigger) and create next material_version.
		next := cand.version + 1
		if _, err := tx.ExecContext(ctx, `UPDATE auth_vault_versions SET state='superseded',revoked_at=clock_timestamp(),
   sealed_ref=NULL,verification_due_at=NULL,epoch=epoch+1
 WHERE entry_id=$1 AND version=$2 AND revoked_at IS NULL`, cand.entryID, cand.version); err != nil {
			return out, err
		}
		versionID := uuid.NewString()
		sealed, err := sealLiveEnvelope(box, versionID, cand.entryID, next, cand.owner, cand.mode, cand.source, expires, expires, merged)
		if err != nil {
			return out, err
		}
		state := "pending"
		var verifiedAt, dueAt any
		var reuseApproved any
		actorRef := ""
		if in.AutoActivate {
			state = "verified"
			verifiedAt = at
			dueAt = expires
			actorRef = in.ActorRef
			if cand.mode == "reusable" {
				reuseApproved = next
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_vault_versions(id,entry_id,version,state,sealed_ref,verified_at,verification_due_at,credential_expires_at,retain_until)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8)`, versionID, cand.entryID, next, state, sealed, verifiedAt, dueAt, expires); err != nil {
			return out, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE auth_vault_entries SET current_version=$2,fingerprint=$3,identity_key=$4,
   auth_kind=$5,source_ref=CASE WHEN $6<>'' THEN $6 ELSE source_ref END,extracted_at=$7,last_seen_at=$7,actor_ref=$8,
   reuse_approved_version=$9 WHERE id=$1`,
			cand.entryID, next, mergedFP, identityKey, merged.AuthKind, in.SourceRef, at, actorRef, reuseApproved); err != nil {
			return out, err
		}
		if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, mergedFP, cand.entryID, next); err != nil {
			return out, err
		}
		if fingerprint != mergedFP {
			if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, fingerprint, cand.entryID, next); err != nil {
				return out, err
			}
		}
		if in.SupersedesFingerprint != "" {
			if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, in.SupersedesFingerprint, cand.entryID, cand.version); err != nil {
				return out, err
			}
		}
		if err := replaceCookieAnchors(ctx, tx, box, cand.entryID, in.Owner, in.Origin, merged.Cookies); err != nil {
			return out, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_session_events(entry_id,action,reason) VALUES($1,'rotate','MATERIAL_ROTATED')`, cand.entryID); err != nil {
			return out, err
		}
		return VaultIngestResult{EntryID: cand.entryID, Version: next, State: state, Action: "rotated", ExpiresAt: expires}, nil
	}

	// 4. New entry.
	entryID := uuid.NewString()
	var sourceTask any
	if mode == "task_only" {
		sourceTask = in.SourceTaskID
	}
	versionID := uuid.NewString()
	sourceTaskID := int64(0)
	if mode == "task_only" {
		sourceTaskID = in.SourceTaskID
	}
	sealed, err := sealLiveEnvelope(box, versionID, entryID, 1, in.Owner, mode, sourceTaskID, expires, expires, p)
	if err != nil {
		return out, err
	}
	state := "pending"
	var verifiedAt, dueAt any
	var reuseApproved any
	actorRef := ""
	if in.AutoActivate {
		state = "verified"
		verifiedAt = at
		dueAt = expires
		actorRef = in.ActorRef
		if mode == "reusable" {
			reuseApproved = int64(1)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO auth_vault_entries(id,owner_user_id,source_task_id,custody_mode,source_kind,
   origin,host,auth_kind,actor_ref,source_ref,identity_key,fingerprint,extracted_at,last_seen_at,reuse_approved_version)
 VALUES($1,$2,$3,$4,'proxy',$5,$6,$7,$8,$9,$10,$11,$12,$12,$13)`,
		entryID, in.Owner, sourceTask, mode, in.Origin, in.Host, in.AuthKind, actorRef, in.SourceRef, identityKey, fingerprint, at, reuseApproved); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO auth_vault_versions(id,entry_id,version,state,sealed_ref,verified_at,verification_due_at,credential_expires_at,retain_until)
 VALUES($1,$2,1,$3,$4,$5,$6,$7,$7)`, versionID, entryID, state, sealed, verifiedAt, dueAt, expires); err != nil {
		return out, err
	}
	if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, fingerprint, entryID, 1); err != nil {
		return out, err
	}
	if in.SupersedesFingerprint != "" && in.SupersedesFingerprint != fingerprint {
		if err := recordEntryFingerprint(ctx, tx, in.Owner, in.Origin, in.SupersedesFingerprint, entryID, 1); err != nil {
			return out, err
		}
	}
	if err := replaceCookieAnchors(ctx, tx, box, entryID, in.Owner, in.Origin, p.Cookies); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO auth_session_events(entry_id,task_id,action,reason)
 VALUES($1,NULLIF($2::bigint,0),'extract','OK')`, entryID, in.SourceTaskID); err != nil {
		return out, err
	}
	return VaultIngestResult{EntryID: entryID, Version: 1, State: state, Action: "created", ExpiresAt: expires}, nil
}

// OpenVaultCredential decrypts and authenticates the live credential payload
// of an entry version. The caller already holds the version/binding locks.
func OpenVaultCredential(ctx context.Context, tx *sql.Tx, e av.Entry, now time.Time) (av.CredentialPayload, error) {
	var payload av.CredentialPayload
	box := activeSecretBox.Load()
	if box == nil {
		return payload, errNoSecretKey
	}
	var versionID, sealed string
	if err := tx.QueryRowContext(ctx, `SELECT id::text,COALESCE(sealed_ref,'')
 FROM auth_vault_versions WHERE entry_id=$1 AND version=$2`, e.ID, e.Version).Scan(&versionID, &sealed); err != nil {
		return payload, err
	}
	if sealed == "" {
		return payload, errVaultMarker
	}
	plain, err := box.openCredential(vaultMarkerRow{versionID, e.ID, e.Version}, sealed)
	if err != nil {
		return payload, errVaultMarker
	}
	var env credentialEnvelope
	if err := json.Unmarshal([]byte(plain), &env); err != nil || env.Binding != vaultMarker(e) || !env.Payload.HasMaterial() {
		return payload, errVaultMarker
	}
	if !now.Before(e.Expires) {
		return payload, errors.New("credential expired")
	}
	return env.Payload, nil
}

// LiveReusableEntries lists verified, reusable live entries matching an
// optional normalized host/origin. Callers still evaluate task eligibility.
// When listing without a host/origin filter, entries are ordered round-robin
// by origin (rank 1 per distinct origin first) so one noisy origin cannot
// starve other origins out of the 100-row discovery window.
func LiveReusableEntries(ctx context.Context, tx *sql.Tx, now time.Time, host, origin string) ([]av.Entry, error) {
	rows, err := tx.QueryContext(ctx, `WITH ranked AS (
 SELECT e.id,
   ROW_NUMBER() OVER (PARTITION BY e.origin ORDER BY v.verified_at DESC NULLS LAST, e.last_seen_at DESC NULLS LAST, e.id) AS origin_rank
 FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 WHERE e.source_kind IN ('proxy','manual') AND e.custody_mode='reusable' AND e.reuse_approved_version=v.version
   AND v.revoked_at IS NULL AND v.state='verified' AND v.verification_due_at>$3
   AND v.credential_expires_at>$3 AND v.retain_until>$3
   AND ($1='' OR e.host=$1) AND ($2='' OR e.origin=$2)
)
SELECT `+vaultProjection+vaultSource+`
 JOIN ranked r ON r.id=e.id
 ORDER BY r.origin_rank ASC, v.verified_at DESC NULLS LAST, e.last_seen_at DESC NULLS LAST, e.id
 LIMIT 100`, host, origin, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []av.Entry{}
	for rows.Next() {
		var e av.Entry
		if err := scanVault(rows, now, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VaultOrigin is one operator allowlist entry and verification contract.
type VaultOrigin struct {
	ID               string    `json:"id"`
	Origin           string    `json:"origin"`
	Host             string    `json:"host"`
	HostOnly         bool      `json:"host_only"`
	AuthHeaders      string    `json:"auth_headers"`
	IgnoreCookies    string    `json:"ignore_cookies"`
	VerifyURL        string    `json:"verify_url"`
	VerifyMethod     string    `json:"verify_method"`
	VerifyStatus     int       `json:"verify_status"`
	VerifyBodyPath   string    `json:"verify_body_path"`
	VerifyExpected   string    `json:"verify_expected"`
	VerifyTTLSeconds int       `json:"verify_ttl_seconds"`
	AutoVerify       bool      `json:"auto_verify"`
	Revision         int64     `json:"revision"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// VaultOriginInput is the validated operator configuration for an origin.
type VaultOriginInput struct {
	Origin           string
	Host             string
	HostOnly         bool
	AuthHeaders      string
	IgnoreCookies    string
	VerifyURL        string
	VerifyMethod     string
	VerifyStatus     int
	VerifyBodyPath   string
	VerifyExpected   string
	VerifyTTLSeconds int
	AutoVerify       bool
}

const vaultOriginCols = `id::text,origin,host,host_only,auth_headers,ignore_cookies,verify_url,verify_method,verify_status,verify_body_path,verify_expected,verify_ttl_seconds,auto_verify,revision,created_at,updated_at`

type vaultOriginScanner interface{ Scan(...any) error }

func scanVaultOrigin(row vaultOriginScanner) (VaultOrigin, error) {
	var o VaultOrigin
	err := row.Scan(&o.ID, &o.Origin, &o.Host, &o.HostOnly, &o.AuthHeaders, &o.IgnoreCookies, &o.VerifyURL, &o.VerifyMethod,
		&o.VerifyStatus, &o.VerifyBodyPath, &o.VerifyExpected, &o.VerifyTTLSeconds, &o.AutoVerify, &o.Revision, &o.CreatedAt, &o.UpdatedAt)
	return o, err
}

func ListVaultOrigins(ctx context.Context, tx *sql.Tx, owner int64) ([]VaultOrigin, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+vaultOriginCols+" FROM auth_vault_origins WHERE owner_user_id=$1 ORDER BY origin", owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VaultOrigin{}
	for rows.Next() {
		o, err := scanVaultOrigin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func VaultOriginByID(ctx context.Context, tx *sql.Tx, owner int64, id string, lock bool) (VaultOrigin, error) {
	q := "SELECT " + vaultOriginCols + " FROM auth_vault_origins WHERE id=$1 AND owner_user_id=$2"
	if lock {
		q += " FOR UPDATE"
	}
	return scanVaultOrigin(tx.QueryRowContext(ctx, q, id, owner))
}

// VaultOriginFor returns the verification contract (owner-scoped) for an
// exact origin, falling back to a host-only contract for the same host.
func VaultOriginFor(ctx context.Context, tx *sql.Tx, owner int64, origin, host string) (VaultOrigin, error) {
	o, err := scanVaultOrigin(tx.QueryRowContext(ctx, "SELECT "+vaultOriginCols+" FROM auth_vault_origins WHERE owner_user_id=$1 AND origin=$2", owner, origin))
	if errors.Is(err, sql.ErrNoRows) && host != "" {
		return scanVaultOrigin(tx.QueryRowContext(ctx, "SELECT "+vaultOriginCols+" FROM auth_vault_origins WHERE owner_user_id=$1 AND host_only=true AND host=$2 ORDER BY id LIMIT 1", owner, host))
	}
	return o, err
}

func CreateVaultOrigin(ctx context.Context, tx *sql.Tx, owner int64, in VaultOriginInput) (VaultOrigin, error) {
	id := uuid.NewString()
	return scanVaultOrigin(tx.QueryRowContext(ctx, `INSERT INTO auth_vault_origins(id,owner_user_id,origin,host,host_only,auth_headers,ignore_cookies,
 verify_url,verify_method,verify_status,verify_body_path,verify_expected,verify_ttl_seconds,auto_verify)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING `+vaultOriginCols,
		id, owner, in.Origin, in.Host, in.HostOnly, in.AuthHeaders, in.IgnoreCookies, in.VerifyURL, in.VerifyMethod,
		in.VerifyStatus, in.VerifyBodyPath, in.VerifyExpected, in.VerifyTTLSeconds, in.AutoVerify))
}

func UpdateVaultOrigin(ctx context.Context, tx *sql.Tx, owner int64, id string, revision int64, in VaultOriginInput) (VaultOrigin, error) {
	return scanVaultOrigin(tx.QueryRowContext(ctx, `UPDATE auth_vault_origins SET
 host=$4,host_only=$5,auth_headers=$6,ignore_cookies=$7,verify_url=$8,verify_method=$9,verify_status=$10,
 verify_body_path=$11,verify_expected=$12,verify_ttl_seconds=$13,auto_verify=$14,revision=revision+1,updated_at=now()
 WHERE id=$1 AND owner_user_id=$2 AND revision=$3 RETURNING `+vaultOriginCols,
		id, owner, revision, in.Host, in.HostOnly, in.AuthHeaders, in.IgnoreCookies, in.VerifyURL, in.VerifyMethod,
		in.VerifyStatus, in.VerifyBodyPath, in.VerifyExpected, in.VerifyTTLSeconds, in.AutoVerify))
}

func DeleteVaultOrigin(ctx context.Context, tx *sql.Tx, owner int64, id string, revision int64) (bool, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM auth_vault_origins WHERE id=$1 AND owner_user_id=$2 AND revision=$3`, id, owner, revision)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

type vaultQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// hostInScopeRule matches a host against one approved scope rule.
func hostInScopeRule(host, kind, domain, netText, value string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch kind {
	case "root_domain", "subdomain", "domain":
		d := strings.ToLower(strings.TrimSpace(domain))
		if d == "" {
			d = strings.ToLower(strings.TrimSpace(value))
		}
		d = strings.TrimSpace(d)
		wildcard := strings.HasPrefix(d, "*.")
		d = strings.TrimSuffix(strings.TrimPrefix(d, "*."), ".")
		if d == "" {
			return false
		}
		if wildcard {
			return host != d && strings.HasSuffix(host, "."+d)
		}
		return host == d || strings.HasSuffix(host, "."+d)
	case "ip", "cidr", "ip_range":
		raw := strings.TrimSpace(netText)
		if raw == "" {
			raw = strings.TrimSpace(value)
		}
		p, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		if strings.Contains(raw, "/") {
			prefix, err := netip.ParsePrefix(raw)
			return err == nil && prefix.Contains(p.Unmap())
		}
		a, err := netip.ParseAddr(raw)
		return err == nil && a.Unmap() == p.Unmap()
	}
	return false
}

// approvedTaskScopeMatch matches a host against operator-approved task_scope
// rows and frozen company egress grants of non-archived, unfinished tasks.
// Domain rules may be written with a leading "*."; matching happens in Go so
// wildcard, IDNA and CIDR spellings cannot be misread by SQL casts.
func approvedTaskScopeMatch(ctx context.Context, q vaultQueryer, taskID int64, host string) (bool, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT ts.kind,COALESCE(ts.domain,''),COALESCE(ts.net::text,''),COALESCE(ts.value,'')
 FROM task_scope ts JOIN tasks t ON t.id=ts.task_id
 WHERE t.deleted_at IS NULL AND t.archived_at IS NULL
   AND t.status NOT IN ('done','failed','timeout')
   AND ts.approved_by_operator=true AND COALESCE(ts.expanded,false)=false
   AND ($1=0 OR ts.task_id=$1)`, taskID)
	if err != nil {
		return false, err
	}
	found := false
	for rows.Next() {
		var kind, domain, netText, value string
		if err := rows.Scan(&kind, &domain, &netText, &value); err != nil {
			rows.Close()
			return false, err
		}
		if hostInScopeRule(host, kind, domain, netText, value) {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	rows.Close()
	if found {
		return true, nil
	}
	rows, err = q.QueryContext(ctx, `SELECT e.kind,e.value FROM task_scope_egress e
 JOIN task_scope ts ON ts.task_id=e.task_id AND ts.kind='company' AND ts.company_id=e.company_id
   AND ts.approved_by_operator=true AND COALESCE(ts.expanded,false)=false
 JOIN tasks t ON t.id=e.task_id
 WHERE t.deleted_at IS NULL AND t.archived_at IS NULL
   AND t.status NOT IN ('done','failed','timeout')
   AND ($1=0 OR e.task_id=$1)`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, val string
		if err := rows.Scan(&kind, &val); err != nil {
			return false, err
		}
		if kind == "domain" {
			d := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(val)), "*."), ".")
			if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
				return true, nil
			}
		} else if kind == "cidr" || kind == "ip" {
			ip, ierr := netip.ParseAddr(host)
			if ierr != nil {
				continue
			}
			raw := strings.TrimSpace(val)
			if pfx, perr := netip.ParsePrefix(raw); perr == nil && pfx.Contains(ip.Unmap()) {
				return true, nil
			}
			if a, aerr := netip.ParseAddr(raw); aerr == nil && a.Unmap() == ip.Unmap() {
				return true, nil
			}
		}
	}
	return false, rows.Err()
}

// VaultTaskHasApprovedScope reports whether taskID has at least one active
// operator-approved scope rule (direct domain/IP/CIDR or company egress grant).
func VaultTaskHasApprovedScope(ctx context.Context, tx *sql.Tx, taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	var has bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM task_scope ts JOIN tasks t ON t.id=ts.task_id
 WHERE t.id=$1 AND t.deleted_at IS NULL AND t.archived_at IS NULL
   AND t.status NOT IN ('done','failed','timeout')
   AND ts.approved_by_operator=true AND COALESCE(ts.expanded,false)=false
   AND ts.kind IN ('root_domain','subdomain','domain','ip','cidr','ip_range','company')
)`, taskID).Scan(&has)
	return has, err
}

// VaultTaskHostAllowed reports whether the task has an operator-approved scope
// (or frozen company grant) covering host. Used for acquisition and managed
// outbound requests.
func VaultTaskHostAllowed(ctx context.Context, tx *sql.Tx, taskID int64, host string) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	return approvedTaskScopeMatch(ctx, tx, taskID, host)
}

// VaultDenylistEntry is one operator-configured capture exclusion rule.
type VaultDenylistEntry struct {
	ID         string    `json:"id"`
	Owner      int64     `json:"-"`
	Pattern    string    `json:"pattern"`
	MatchKind  string    `json:"match_kind"`
	Normalized string    `json:"normalized"`
	Note       string    `json:"note"`
	Revision   int64     `json:"revision"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// VaultDenylistInput carries normalized fields for creating or updating one
// capture denylist entry.
type VaultDenylistInput struct {
	Pattern    string
	MatchKind  string
	Normalized string
	Note       string
}

const vaultDenylistCols = `id::text,owner_user_id,pattern,match_kind,normalized,note,revision,created_at,updated_at`

func scanVaultDenylist(row vaultScanner) (VaultDenylistEntry, error) {
	var d VaultDenylistEntry
	err := row.Scan(&d.ID, &d.Owner, &d.Pattern, &d.MatchKind, &d.Normalized, &d.Note, &d.Revision, &d.CreatedAt, &d.UpdatedAt)
	return d, err
}

func ListVaultDenylist(ctx context.Context, tx *sql.Tx, owner int64) ([]VaultDenylistEntry, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+vaultDenylistCols+" FROM auth_vault_denylist WHERE owner_user_id=$1 ORDER BY created_at DESC, id DESC", owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VaultDenylistEntry{}
	for rows.Next() {
		d, err := scanVaultDenylist(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func VaultDenylistByID(ctx context.Context, tx *sql.Tx, owner int64, id string, forUpdate bool) (VaultDenylistEntry, error) {
	q := "SELECT " + vaultDenylistCols + " FROM auth_vault_denylist WHERE id=$1 AND owner_user_id=$2"
	if forUpdate {
		q += " FOR UPDATE"
	}
	return scanVaultDenylist(tx.QueryRowContext(ctx, q, id, owner))
}

func CreateVaultDenylist(ctx context.Context, tx *sql.Tx, owner int64, in VaultDenylistInput) (VaultDenylistEntry, error) {
	return scanVaultDenylist(tx.QueryRowContext(ctx, `INSERT INTO auth_vault_denylist(id,owner_user_id,pattern,match_kind,normalized,note)
 VALUES($1,$2,$3,$4,$5,$6) RETURNING `+vaultDenylistCols,
		uuid.NewString(), owner, in.Pattern, in.MatchKind, in.Normalized, in.Note))
}

func UpdateVaultDenylist(ctx context.Context, tx *sql.Tx, owner int64, id string, revision int64, in VaultDenylistInput) (VaultDenylistEntry, error) {
	return scanVaultDenylist(tx.QueryRowContext(ctx, `UPDATE auth_vault_denylist SET
 pattern=$4,match_kind=$5,normalized=$6,note=$7,revision=revision+1,updated_at=now()
 WHERE id=$1 AND owner_user_id=$2 AND revision=$3 RETURNING `+vaultDenylistCols,
		id, owner, revision, in.Pattern, in.MatchKind, in.Normalized, in.Note))
}

func DeleteVaultDenylist(ctx context.Context, tx *sql.Tx, owner int64, id string, revision int64) (bool, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM auth_vault_denylist WHERE id=$1 AND owner_user_id=$2 AND revision=$3`, id, owner, revision)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListActiveVaultDenylistRules returns all capture denylist rules belonging to
// enabled vault administrators.
func ListActiveVaultDenylistRules(ctx context.Context, q vaultQueryer, adminIDs []int64) ([]av.DenylistRule, error) {
	if len(adminIDs) == 0 {
		return nil, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT d.pattern,d.match_kind,d.normalized
 FROM auth_vault_denylist d JOIN users u ON u.id=d.owner_user_id
 WHERE u.disabled_at IS NULL AND d.owner_user_id=ANY($1::bigint[])
 ORDER BY d.created_at DESC, d.id DESC`, adminIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []av.DenylistRule{}
	for rows.Next() {
		var r av.DenylistRule
		if err := rows.Scan(&r.Pattern, &r.MatchKind, &r.Normalized); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// VaultHostDenied reports whether (origin, host) matches any active capture
// denylist rule belonging to the enabled vault administrators.
func VaultHostDenied(ctx context.Context, q vaultQueryer, adminIDs []int64, origin, host string) (bool, error) {
	rules, err := ListActiveVaultDenylistRules(ctx, q, adminIDs)
	if err != nil {
		return false, err
	}
	return av.DenylistMatches(rules, origin, host), nil
}

// VaultExtractionAllowed reports whether proxy traffic for origin/host matches
// an explicit allowlist row belonging to exactly one enabled vault administrator
// (honoring host_only consistently).
func (d *DB) VaultExtractionAllowed(ctx context.Context, origin, host string, adminIDs []int64) (bool, error) {
	if len(adminIDs) == 0 {
		return false, nil
	}
	var ok bool
	err := d.QueryRowContext(ctx, `SELECT count(DISTINCT o.owner_user_id)=1
 FROM auth_vault_origins o JOIN users u ON u.id=o.owner_user_id
 WHERE u.disabled_at IS NULL AND o.owner_user_id=ANY($3::bigint[])
   AND ((o.host_only=true AND o.host=$2) OR (o.host_only=false AND o.origin=$1))`, origin, host, adminIDs).Scan(&ok)
	return ok, err
}

// VaultPolicy is the per-task vault policy row. Revision 0 means no row has
// been persisted yet; every inserted row starts at revision 1.
type VaultPolicy struct {
	TaskID             int64 `json:"task_id"`
	AutoBindVaultScope bool  `json:"auto_bind_vault_scope"`
	Revision           int64 `json:"revision"`
}

// ErrVaultPolicyConflict reports a stale or concurrent policy update.
var ErrVaultPolicyConflict = errors.New("vault policy revision conflict")

func VaultTaskPolicy(ctx context.Context, tx *sql.Tx, taskID int64) (VaultPolicy, error) {
	p := VaultPolicy{TaskID: taskID}
	err := tx.QueryRowContext(ctx, `SELECT auto_bind_vault_scope,revision FROM task_auth_policies WHERE task_id=$1`, taskID).Scan(&p.AutoBindVaultScope, &p.Revision)
	if err == sql.ErrNoRows {
		return p, nil
	}
	return p, err
}

// SetVaultTaskPolicy applies one conditional policy update. expectedRevision 0
// inserts the first row; any other value updates only that exact revision.
func SetVaultTaskPolicy(ctx context.Context, tx *sql.Tx, taskID, actor int64, auto bool, expectedRevision int64) (VaultPolicy, error) {
	if expectedRevision < 0 {
		return VaultPolicy{}, ErrVaultPolicyConflict
	}
	var p VaultPolicy
	var err error
	if expectedRevision == 0 {
		err = tx.QueryRowContext(ctx, `INSERT INTO task_auth_policies(task_id,auto_bind_vault_scope,updated_by,updated_at,revision)
 VALUES($1,$2,$3,now(),1) ON CONFLICT(task_id) DO NOTHING
 RETURNING task_id,auto_bind_vault_scope,revision`, taskID, auto, actor).Scan(&p.TaskID, &p.AutoBindVaultScope, &p.Revision)
	} else {
		err = tx.QueryRowContext(ctx, `UPDATE task_auth_policies SET auto_bind_vault_scope=$2,updated_by=$3,updated_at=now(),revision=revision+1
 WHERE task_id=$1 AND revision=$4
 RETURNING task_id,auto_bind_vault_scope,revision`, taskID, auto, actor, expectedRevision).Scan(&p.TaskID, &p.AutoBindVaultScope, &p.Revision)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return VaultPolicy{}, ErrVaultPolicyConflict
	}
	return p, err
}

// VaultAcquisition is one pending/decided acquire_auth_session request.
type VaultAcquisition struct {
	ID         string     `json:"id"`
	TaskID     int64      `json:"task_id"`
	EntryID    string     `json:"entry_id"`
	Version    int64      `json:"material_version"`
	SessionKey string     `json:"session_key"`
	Host       string     `json:"host"`
	Origin     string     `json:"origin"`
	AuthKind   string     `json:"auth_kind,omitempty"`
	ActorRef   string     `json:"actor_ref,omitempty"`
	Status     string     `json:"status"`
	BindingID  string     `json:"-"`
	Owner      int64      `json:"-"`
	CanDecide  bool       `json:"can_decide"`
	CreatedAt  time.Time  `json:"created_at"`
	DecidedAt  *time.Time `json:"decided_at,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
}

const vaultAcqCols = `a.id::text,a.task_id,a.entry_id::text,a.material_version,a.session_key,a.host,a.origin,
 COALESCE(e.auth_kind,''),COALESCE(e.actor_ref,''),a.status,COALESCE(a.binding_id::text,''),e.owner_user_id,a.created_at,a.decided_at,a.expires_at`

func scanVaultAcquisition(row vaultScanner) (VaultAcquisition, error) {
	var a VaultAcquisition
	err := row.Scan(&a.ID, &a.TaskID, &a.EntryID, &a.Version, &a.SessionKey, &a.Host, &a.Origin, &a.AuthKind, &a.ActorRef, &a.Status, &a.BindingID, &a.Owner, &a.CreatedAt, &a.DecidedAt, &a.ExpiresAt)
	return a, err
}

// VaultAcquisitionPage is one stable page of pending acquisition requests.
// Total uses the same permission/state filters and ignores the cursor.
type VaultAcquisitionPage struct {
	Items []VaultAcquisition
	Total int
	Next  string
}

const VaultAcquisitionPageSize = 100

func EncodeVaultAcquisitionCursor(createdAt time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(createdAt.UTC().Format(time.RFC3339Nano) + "|" + id))
}

func DecodeVaultAcquisitionCursor(raw string) (time.Time, string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("invalid acquisition cursor")
	}
	parts := strings.SplitN(string(decoded), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, "", fmt.Errorf("invalid acquisition cursor")
	}
	at, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, "", fmt.Errorf("invalid acquisition cursor")
	}
	if u, err := uuid.Parse(parts[1]); err != nil || u == uuid.Nil || parts[1] != u.String() {
		return time.Time{}, "", fmt.Errorf("invalid acquisition cursor")
	}
	return at, parts[1], nil
}

const vaultTaskAcqFilter = ` FROM auth_vault_acquisitions a
 JOIN auth_vault_entries e ON e.id=a.entry_id
 JOIN tasks t ON t.id=a.task_id
 WHERE a.task_id=$1
   AND a.status='pending'
   AND a.expires_at>now()
   AND t.deleted_at IS NULL AND t.archived_at IS NULL
   AND t.status NOT IN ('done','failed','timeout')`

const vaultOwnerAcqFilter = ` FROM auth_vault_acquisitions a
 JOIN auth_vault_entries e ON e.id=a.entry_id
 JOIN tasks t ON t.id=a.task_id
 WHERE e.owner_user_id=$1
   AND a.status='pending'
   AND a.expires_at>now()
   AND t.deleted_at IS NULL AND t.archived_at IS NULL
   AND t.status NOT IN ('done','failed','timeout')`

func listVaultAcquisitionPage(ctx context.Context, tx *sql.Tx, filter string, ownerOrTask int64, cursor string) (VaultAcquisitionPage, error) {
	page := VaultAcquisitionPage{Items: []VaultAcquisition{}}
	if err := tx.QueryRowContext(ctx, "SELECT count(*)"+filter, ownerOrTask).Scan(&page.Total); err != nil {
		return page, err
	}
	var cursorAt any
	var cursorID any
	if cursor != "" {
		at, id, err := DecodeVaultAcquisitionCursor(cursor)
		if err != nil {
			return page, err
		}
		cursorAt, cursorID = at, id
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+vaultAcqCols+filter+`
   AND ($2::timestamptz IS NULL OR (a.created_at,a.id)<($2,$3::uuid))
 ORDER BY a.created_at DESC,a.id DESC LIMIT $4`, ownerOrTask, cursorAt, cursorID, VaultAcquisitionPageSize+1)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanVaultAcquisition(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, a)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) > VaultAcquisitionPageSize {
		page.Items = page.Items[:VaultAcquisitionPageSize]
		last := page.Items[len(page.Items)-1]
		page.Next = EncodeVaultAcquisitionCursor(last.CreatedAt, last.ID)
	}
	return page, nil
}

// ListVaultAcquisitionsPage returns one stable, permission-filtered page. When
// pendingOnly is false it preserves the history listing contract.
func ListVaultAcquisitionsPage(ctx context.Context, tx *sql.Tx, taskID int64, pendingOnly bool, cursor string) (VaultAcquisitionPage, error) {
	if pendingOnly {
		return listVaultAcquisitionPage(ctx, tx, vaultTaskAcqFilter, taskID, cursor)
	}
	list, err := ListVaultAcquisitions(ctx, tx, taskID, false)
	return VaultAcquisitionPage{Items: list, Total: len(list)}, err
}

func ListVaultAcquisitions(ctx context.Context, tx *sql.Tx, taskID int64, pendingOnly bool) ([]VaultAcquisition, error) {
	q := "SELECT " + vaultAcqCols + ` FROM auth_vault_acquisitions a JOIN auth_vault_entries e ON e.id=a.entry_id
 WHERE a.task_id=$1`
	if pendingOnly {
		q += ` AND a.status='pending' AND a.expires_at>now()`
	}
	q += ` ORDER BY a.created_at DESC,a.id DESC LIMIT 100`
	rows, err := tx.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VaultAcquisition{}
	for rows.Next() {
		a, err := scanVaultAcquisition(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListOwnerPendingVaultAcquisitionsPage returns pending, unexpired acquisition
// requests for active tasks targeting entries owned by owner, with a stable
// cursor and a total that ignores the cursor.
func ListOwnerPendingVaultAcquisitionsPage(ctx context.Context, tx *sql.Tx, owner int64, cursor string) (VaultAcquisitionPage, error) {
	return listVaultAcquisitionPage(ctx, tx, vaultOwnerAcqFilter, owner, cursor)
}

func ListOwnerPendingVaultAcquisitions(ctx context.Context, tx *sql.Tx, owner int64) ([]VaultAcquisition, error) {
	page, err := ListOwnerPendingVaultAcquisitionsPage(ctx, tx, owner, "")
	return page.Items, err
}

func LockVaultAcquisition(ctx context.Context, tx *sql.Tx, taskID int64, id string) (VaultAcquisition, error) {
	return scanVaultAcquisition(tx.QueryRowContext(ctx, "SELECT "+vaultAcqCols+` FROM auth_vault_acquisitions a JOIN auth_vault_entries e ON e.id=a.entry_id
 WHERE a.task_id=$1 AND a.id=$2 FOR UPDATE OF a`, taskID, id))
}

func FindPendingVaultAcquisition(ctx context.Context, tx *sql.Tx, taskID int64, entryID string) (VaultAcquisition, error) {
	return scanVaultAcquisition(tx.QueryRowContext(ctx, "SELECT "+vaultAcqCols+` FROM auth_vault_acquisitions a JOIN auth_vault_entries e ON e.id=a.entry_id
 WHERE a.task_id=$1 AND a.entry_id=$2 AND a.status='pending' AND a.expires_at>now()`, taskID, entryID))
}

func CreateVaultAcquisition(ctx context.Context, tx *sql.Tx, taskID int64, entryID string, version int64, key, host, origin, runID string) (VaultAcquisition, error) {
	var run any
	if u, err := uuid.Parse(runID); err == nil {
		run = u.String()
	}
	// An expired pending row still occupies the unique partial index until the
	// background sweep runs; close it first so a fresh request can be stored.
	if _, err := tx.ExecContext(ctx, `UPDATE auth_vault_acquisitions SET status='expired',decided_at=now()
 WHERE task_id=$1 AND entry_id=$2 AND status='pending' AND expires_at<=now()`, taskID, entryID); err != nil {
		return VaultAcquisition{}, err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO auth_vault_acquisitions(id,task_id,entry_id,material_version,session_key,host,origin,requested_by_run)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, uuid.NewString(), taskID, entryID, version, key, host, origin, run)
	if err != nil {
		return VaultAcquisition{}, err
	}
	return FindPendingVaultAcquisition(ctx, tx, taskID, entryID)
}

// VaultActiveBindingForEntry returns the active binding of taskID for entryID.
func VaultActiveBindingForEntry(ctx context.Context, tx *sql.Tx, taskID int64, entryID string, now time.Time) (bindingID, key string, version int64, until time.Time, err error) {
	err = tx.QueryRowContext(ctx, `SELECT id::text,session_key,material_version,binding_until FROM task_auth_sessions
 WHERE task_id=$1 AND entry_id=$2 AND revoked_at IS NULL AND binding_until>$3`, taskID, entryID, now).
		Scan(&bindingID, &key, &version, &until)
	return
}

// VaultCommitOutcome distinguishes confirmed persistence, confirmed rollback,
// and indeterminate reconciliation when a Commit response is lost.
type VaultCommitOutcome string

const (
	VaultCommitConfirmed VaultCommitOutcome = "confirmed"
	VaultCommitNotFound  VaultCommitOutcome = "not_found"
	VaultCommitUnknown   VaultCommitOutcome = "unknown"
)

// VaultRecordEvent appends an audit event with the schema's enum constraints.
func VaultRecordEvent(ctx context.Context, tx *sql.Tx, entryID string, taskID, actor int64, action, reason string) error {
	return VaultRecordEventWithOperation(ctx, tx, entryID, taskID, actor, action, reason, "")
}

// VaultRecordEventWithOperation appends an audit event tagged with a stable
// unique operation UUID when supplied.
func VaultRecordEventWithOperation(ctx context.Context, tx *sql.Tx, entryID string, taskID, actor int64, action, reason, operationID string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO auth_session_events(entry_id,task_id,actor_id,action,reason,operation_id)
 VALUES(NULLIF($1,'')::uuid,NULLIF($2::bigint,0),NULLIF($3::bigint,0),$4,$5,NULLIF($6,'')::uuid)`,
		entryID, taskID, actor, action, reason, strings.TrimSpace(operationID))
	return err
}

// VaultReconcileOperation checks whether one exact operation UUID persisted in
// auth_session_events. It never falls back to fuzzy (entry, task, timestamp)
// matching, and returns VaultCommitUnknown when the operation ID is missing or
// reconciliation cannot reach PostgreSQL.
func VaultReconcileOperation(ctx context.Context, pg *DB, operationID string) (VaultCommitOutcome, error) {
	op := strings.TrimSpace(operationID)
	if pg == nil || op == "" {
		return VaultCommitUnknown, nil
	}
	var exists bool
	if err := pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM auth_session_events WHERE operation_id=$1::uuid)`, op).Scan(&exists); err != nil {
		return VaultCommitUnknown, err
	}
	if exists {
		return VaultCommitConfirmed, nil
	}
	return VaultCommitNotFound, nil
}

// VaultVerifyUpdate applies a verification verdict to a live version.
func VaultVerifyUpdate(ctx context.Context, tx *sql.Tx, entryID string, version, epoch int64, state, actorRef string, verifiedAt, due *time.Time, now time.Time) (bool, error) {
	var result sql.Result
	var err error
	switch state {
	case "verified":
		if verifiedAt == nil || due == nil || !due.After(*verifiedAt) {
			return false, errors.New("invalid verification window")
		}
		result, err = tx.ExecContext(ctx, `UPDATE auth_vault_versions SET state='verified',verified_at=$4,verification_due_at=$5,
   epoch=epoch+1 WHERE entry_id=$1 AND version=$2 AND epoch=$3 AND revoked_at IS NULL
   AND retain_until>clock_timestamp() AND credential_expires_at>clock_timestamp()
   AND (login_until IS NULL OR login_until>clock_timestamp())`, entryID, version, epoch, *verifiedAt, *due)
		if err == nil {
			if n, _ := result.RowsAffected(); n != 1 {
				return false, nil
			}
			_, err = tx.ExecContext(ctx, `UPDATE auth_vault_entries SET actor_ref=$2 WHERE id=$1`, entryID, actorRef)
		}
	case "stale":
		result, err = tx.ExecContext(ctx, `UPDATE auth_vault_versions SET state='stale',verification_due_at=NULL,epoch=epoch+1
 WHERE entry_id=$1 AND version=$2 AND epoch=$3 AND revoked_at IS NULL`, entryID, version, epoch)
	case "invalid", "revoked", "expired":
		result, err = tx.ExecContext(ctx, `UPDATE auth_vault_versions SET state=$4,revoked_at=clock_timestamp(),sealed_ref=NULL,
   verification_due_at=NULL,epoch=epoch+1 WHERE entry_id=$1 AND version=$2 AND epoch=$3 AND revoked_at IS NULL`, entryID, version, epoch, state)
	default:
		return false, fmt.Errorf("unsupported verification state %q", state)
	}
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// RewriteVaultCredentialBinding reseals the active credential envelope with a
// new custody binding (mode/source) while keeping the same version row and
// AAD. It is used when an operator reclassifies a live entry; without it the
// stored Binding string would no longer match vaultMarker and the material
// would become permanently unreadable.
func RewriteVaultCredentialBinding(ctx context.Context, tx *sql.Tx, e av.Entry, mode string, source int64) (bool, error) {
	box := activeSecretBox.Load()
	if box == nil {
		return false, errNoSecretKey
	}
	var versionID, sealed string
	err := tx.QueryRowContext(ctx, `SELECT id::text,COALESCE(sealed_ref,'')
 FROM auth_vault_versions WHERE entry_id=$1 AND version=$2 AND revoked_at IS NULL FOR UPDATE`, e.ID, e.Version).Scan(&versionID, &sealed)
	if errors.Is(err, sql.ErrNoRows) || sealed == "" {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	plain, err := box.openCredential(vaultMarkerRow{versionID, e.ID, e.Version}, sealed)
	if err != nil {
		return false, errVaultMarker
	}
	var env credentialEnvelope
	if json.Unmarshal([]byte(plain), &env) != nil || env.Binding != vaultMarker(e) || !env.Payload.HasMaterial() {
		return false, errVaultMarker
	}
	next := e
	next.Mode, next.Source = mode, source
	env.Binding = vaultMarker(next)
	raw, err := json.Marshal(env)
	if err != nil {
		return false, err
	}
	resealed, err := box.sealCredential(vaultMarkerRow{versionID, e.ID, e.Version}, string(raw))
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE auth_vault_versions SET sealed_ref=$2,epoch=epoch+1
 WHERE id=$1 AND sealed_ref=$3 AND revoked_at IS NULL`, versionID, resealed, sealed)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func splitStableAnchors(anchors []VaultCookieAnchor) (names, hmacs []string) {
	seen := map[string]bool{}
	for _, a := range anchors {
		if a.Volatile || a.Name == "" || a.ValueHMAC == "" || seen[a.Name] {
			continue
		}
		seen[a.Name] = true
		names = append(names, a.Name)
		hmacs = append(hmacs, a.ValueHMAC)
	}
	return names, hmacs
}

// InvalidateVaultCredentialByFingerprint closes every active live entry whose
// current or historical fingerprint matches the observed credential, or whose
// stored non-volatile cookie anchors match any explicitly deleted session
// cookie. The existing epoch trigger revokes task bindings and leases.
func InvalidateVaultCredentialByFingerprint(ctx context.Context, tx *sql.Tx, owner int64, origin, fingerprint, reason string, deletedAnchors ...VaultCookieAnchor) ([]string, error) {
	if owner <= 0 || origin == "" {
		return nil, nil
	}
	anchorNames, anchorHMACs := splitStableAnchors(deletedAnchors)
	if fingerprint == "" && len(anchorNames) == 0 {
		return nil, nil
	}
	if reason == "" {
		reason = "SESSION_CLEARED"
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.id::text,v.version,v.epoch,v.id::text
 FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 WHERE e.owner_user_id=$1 AND e.origin=$2
   AND e.source_kind IN ('proxy','manual') AND v.revoked_at IS NULL
   AND v.state IN ('pending','verified','stale','suspended')
   AND (
     ($3<>'' AND (e.fingerprint=$3 OR EXISTS(
       SELECT 1 FROM auth_vault_entry_fingerprints fp
       WHERE fp.owner_user_id=$1 AND fp.origin=$2 AND fp.fingerprint=$3 AND fp.entry_id=e.id
     )))
     OR (cardinality($4::text[])>0 AND EXISTS(
       SELECT 1 FROM auth_vault_cookie_anchors a
       JOIN unnest($4::text[], $5::text[]) AS q(cname, vh)
         ON a.cookie_name=q.cname AND a.value_hmac=q.vh
       WHERE a.entry_id=e.id AND a.owner_user_id=$1 AND a.origin=$2 AND NOT a.is_volatile
     ))
   )
 FOR UPDATE OF e,v`, owner, origin, fingerprint, anchorNames, anchorHMACs)
	if err != nil {
		return nil, err
	}
	type target struct {
		entry, versionID string
		version, epoch   int64
	}
	var targets []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.entry, &t.version, &t.epoch, &t.versionID); err != nil {
			rows.Close()
			return nil, err
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var changed []string
	for _, t := range targets {
		res, err := tx.ExecContext(ctx, `UPDATE auth_vault_versions SET state='invalid',revoked_at=clock_timestamp(),
   sealed_ref=NULL,verification_due_at=NULL,epoch=epoch+1
 WHERE entry_id=$1 AND version=$2 AND epoch=$3 AND revoked_at IS NULL`, t.entry, t.version, t.epoch)
		if err != nil {
			return changed, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_vault_cookie_anchors WHERE entry_id=$1`, t.entry); err != nil {
			return changed, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_session_events(entry_id,action,reason)
 VALUES($1,'invalidate',$2)`, t.entry, reason); err != nil {
			return changed, err
		}
		changed = append(changed, t.entry)
	}
	return changed, nil
}

// StaleVaultCredentialByFingerprint marks active verified live entries matching
// the observed credential (by current/historical fingerprint or non-conflicting
// stable cookie anchors) as stale (e.g. after proxy traffic sees 401 or a
// login redirect) so active task bindings/leases stop using them immediately
// while preserving the sealed material for re-verification or rotation.
func StaleVaultCredentialByFingerprint(ctx context.Context, tx *sql.Tx, owner int64, origin, fingerprint, reason string, reqAnchors ...VaultCookieAnchor) ([]string, error) {
	if owner <= 0 || origin == "" {
		return nil, nil
	}
	anchorNames, anchorHMACs := splitStableAnchors(reqAnchors)
	if fingerprint == "" && len(anchorNames) == 0 {
		return nil, nil
	}
	if reason == "" {
		reason = "AUTHENTICATION_REQUIRED"
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.id::text,v.version,v.epoch
 FROM auth_vault_entries e JOIN auth_vault_versions v ON v.entry_id=e.id AND v.version=e.current_version
 WHERE e.owner_user_id=$1 AND e.origin=$2
   AND e.source_kind IN ('proxy','manual') AND v.revoked_at IS NULL AND v.state='verified'
   AND (
     ($3<>'' AND (e.fingerprint=$3 OR EXISTS(
       SELECT 1 FROM auth_vault_entry_fingerprints fp
       WHERE fp.owner_user_id=$1 AND fp.origin=$2 AND fp.fingerprint=$3 AND fp.entry_id=e.id
     )))
     OR (cardinality($4::text[])>0 AND e.auth_kind='cookie'
       AND EXISTS(
         SELECT 1 FROM auth_vault_cookie_anchors a
         JOIN unnest($4::text[], $5::text[]) AS q(cname, vh)
           ON a.cookie_name=q.cname AND a.value_hmac=q.vh
         WHERE a.entry_id=e.id AND a.owner_user_id=$1 AND a.origin=$2 AND NOT a.is_volatile
       )
       AND NOT EXISTS(
         SELECT 1 FROM auth_vault_cookie_anchors a
         JOIN unnest($4::text[], $5::text[]) AS q(cname, vh)
           ON a.cookie_name=q.cname AND a.value_hmac<>q.vh
         WHERE a.entry_id=e.id AND a.owner_user_id=$1 AND a.origin=$2 AND NOT a.is_volatile
       )
     )
   )
 FOR UPDATE OF e,v`, owner, origin, fingerprint, anchorNames, anchorHMACs)
	if err != nil {
		return nil, err
	}
	type target struct {
		entry          string
		version, epoch int64
	}
	var targets []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.entry, &t.version, &t.epoch); err != nil {
			rows.Close()
			return nil, err
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var changed []string
	for _, t := range targets {
		res, err := tx.ExecContext(ctx, `UPDATE auth_vault_versions SET state='stale',verification_due_at=NULL,epoch=epoch+1
 WHERE entry_id=$1 AND version=$2 AND epoch=$3 AND revoked_at IS NULL AND state='verified'`, t.entry, t.version, t.epoch)
		if err != nil {
			return changed, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_session_events(entry_id,action,reason)
 VALUES($1,'stale',$2)`, t.entry, reason); err != nil {
			return changed, err
		}
		changed = append(changed, t.entry)
	}
	return changed, nil
}

// ReserveVaultVerification serializes verification and records an ATTEMPT
// event immediately, so an in-flight network request consumes budget even if
// the process dies before the result is written.
func ReserveVaultVerification(ctx context.Context, tx *sql.Tx, entryID string, taskID int64, now time.Time, cooldown time.Duration, hourly int) (int64, bool, error) {
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('auth-verify-'||$1,0))", entryID); err != nil {
		return 0, false, err
	}
	var entryCount, taskCount int
	var last *time.Time
	err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE entry_id=$1),count(*) FILTER(WHERE task_id=$2 AND $2::bigint>0),
 max(occurred_at) FILTER(WHERE entry_id=$1)
 FROM auth_session_events WHERE action='verify'
 AND (entry_id=$1 OR ($2::bigint>0 AND task_id=$2)) AND occurred_at>=now()-interval '1 hour'`, entryID, taskID).
		Scan(&entryCount, &taskCount, &last)
	if err != nil {
		return 0, false, err
	}
	if entryCount >= hourly || taskCount >= hourly || (last != nil && now.Sub(*last) < cooldown) {
		return 0, false, nil
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO auth_session_events(entry_id,task_id,action,reason)
 VALUES($1,NULLIF($2::bigint,0),'verify','ATTEMPT') RETURNING id`, entryID, taskID).Scan(&id)
	return id, err == nil, err
}
