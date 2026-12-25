package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/google/uuid"
)

func decodeStrictObject(body []byte, allowed map[string]bool) (map[string]json.RawMessage, error) {
	data := bytes.TrimSpace(body)
	if len(data) == 0 || data[0] != '{' {
		return nil, invalidVault
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, invalidVault
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, invalidVault
		}
		key, ok := k.(string)
		if !ok || !allowed[key] {
			return nil, invalidVault
		}
		if _, dup := out[key]; dup {
			return nil, invalidVault
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil || len(raw) == 0 || string(raw) == "null" {
			return nil, invalidVault
		}
		out[key] = raw
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, invalidVault
	}
	if dec.More() {
		return nil, invalidVault
	}
	if _, err := dec.Token(); err == nil {
		return nil, invalidVault
	}
	return out, nil
}

func validBodyPath(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return true
	}
	if len(path) > 128 {
		return false
	}
	path = strings.TrimPrefix(path, "$.")
	for _, seg := range strings.Split(path, ".") {
		if seg == "" || len(seg) > 64 {
			return false
		}
		for _, r := range seg {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '$') {
				return false
			}
		}
	}
	return true
}

// buildVaultOriginInput validates and normalizes an operator's origin
// allowlist/verification contract, merging over an existing row on update.
func buildVaultOriginInput(fields map[string]json.RawMessage, existing *db.VaultOrigin, strict bool) (db.VaultOriginInput, error) {
	var out db.VaultOriginInput
	getString := func(key string, dst *string) error {
		raw, ok := fields[key]
		if !ok {
			return nil
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return invalidVault
		}
		return nil
	}
	getBool := func(key string, dst *bool) error {
		raw, ok := fields[key]
		if !ok {
			return nil
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return invalidVault
		}
		return nil
	}
	getInt := func(key string, dst *int) error {
		raw, ok := fields[key]
		if !ok {
			return nil
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return invalidVault
		}
		return nil
	}
	originRaw := ""
	hostOnly := false
	authHeaders := ""
	ignoreCookies := ""
	verifyURL := ""
	verifyMethod := "GET"
	verifyStatus := 200
	verifyBodyPath := ""
	verifyExpected := ""
	verifyTTL := 300
	autoVerify := false
	if existing != nil {
		originRaw = existing.Origin
		hostOnly = existing.HostOnly
		authHeaders = existing.AuthHeaders
		ignoreCookies = existing.IgnoreCookies
		verifyURL = existing.VerifyURL
		verifyMethod = existing.VerifyMethod
		verifyStatus = existing.VerifyStatus
		verifyBodyPath = existing.VerifyBodyPath
		verifyExpected = existing.VerifyExpected
		verifyTTL = existing.VerifyTTLSeconds
		autoVerify = existing.AutoVerify
	}
	if _, ok := fields["origin"]; ok {
		if err := json.Unmarshal(fields["origin"], &originRaw); err != nil {
			return out, invalidVault
		}
	} else if existing == nil {
		return out, invalidVault
	}
	hostOnlyExplicit := false
	if raw, ok := fields["host_only"]; ok {
		hostOnlyExplicit = true
		if err := json.Unmarshal(raw, &hostOnly); err != nil {
			return out, invalidVault
		}
	}
	if err := getString("auth_headers", &authHeaders); err != nil {
		return out, err
	}
	if err := getString("ignore_cookies", &ignoreCookies); err != nil {
		return out, err
	}
	if err := getString("verify_url", &verifyURL); err != nil {
		return out, err
	}
	if err := getString("verify_method", &verifyMethod); err != nil {
		return out, err
	}
	if err := getInt("verify_status", &verifyStatus); err != nil {
		return out, err
	}
	if err := getString("verify_body_path", &verifyBodyPath); err != nil {
		return out, err
	}
	if err := getString("verify_expected", &verifyExpected); err != nil {
		return out, err
	}
	if err := getInt("verify_ttl_seconds", &verifyTTL); err != nil {
		return out, err
	}
	if err := getBool("auto_verify", &autoVerify); err != nil {
		return out, err
	}
	originRaw = strings.TrimSpace(originRaw)
	if originRaw == "" {
		return out, invalidVault
	}
	var origin, host string
	if strings.Contains(originRaw, "://") {
		var err error
		origin, host, err = av.NormalizeOrigin(originRaw)
		if err != nil {
			return out, invalidVault
		}
	} else if existing == nil || fields["origin"] != nil {
		h, err := av.NormalizeHost(originRaw)
		if err != nil {
			return out, invalidVault
		}
		if hostOnlyExplicit && !hostOnly {
			return out, invalidVault
		}
		host, hostOnly = h, true
		if strings.Contains(h, ":") {
			origin = "https://[" + h + "]"
		} else {
			origin = "https://" + h
		}
	} else {
		origin, host = existing.Origin, existing.Host
	}
	if len(origin) > 512 || host == "" {
		return out, invalidVault
	}
	// Custom auth headers: canonical unique names, never reserved headers.
	var headers []string
	seenHeader := map[string]bool{}
	for _, name := range av.ParseAuthHeaders(authHeaders) {
		if !av.ValidateAuthHeaderName(name) || av.HeaderDenied(name, nil) || name == "Cookie" || name == "Authorization" {
			return out, invalidVault
		}
		canon := http.CanonicalHeaderKey(name)
		lower := strings.ToLower(canon)
		if seenHeader[lower] {
			continue
		}
		seenHeader[lower] = true
		headers = append(headers, canon)
	}
	// Ignore list: comma-separated simple cookie names.
	var ignored []string
	seenIgnore := map[string]bool{}
	for _, name := range strings.Split(ignoreCookies, ",") {
		n := strings.ToLower(strings.TrimSpace(name))
		if n == "" {
			continue
		}
		if len(n) > 64 || strings.ContainsAny(n, " \t\r\n;=") {
			return out, invalidVault
		}
		if !seenIgnore[n] {
			seenIgnore[n] = true
			ignored = append(ignored, n)
		}
	}
	if existing != nil && origin != existing.Origin {
		return out, invalidVault
	}
	verifyURL = strings.TrimSpace(verifyURL)
	verifyMethod = strings.ToUpper(strings.TrimSpace(verifyMethod))
	if verifyMethod == "" {
		verifyMethod = http.MethodGet
	}
	if verifyMethod != http.MethodGet {
		return out, invalidVault
	}
	if strict {
		if verifyStatus != http.StatusOK {
			return out, invalidVault
		}
	} else if verifyStatus < 200 || verifyStatus > 299 {
		return out, invalidVault
	}
	if verifyTTL < 30 || verifyTTL > 3600 {
		return out, invalidVault
	}
	verifyBodyPath = strings.TrimSpace(verifyBodyPath)
	if !validBodyPath(verifyBodyPath) || len(verifyExpected) > 256 {
		return out, invalidVault
	}
	for _, r := range verifyExpected {
		if r < 0x20 || r == 0x7f {
			return out, invalidVault
		}
	}
	if verifyURL != "" {
		target, vorigin, _, err := av.TargetOrigin(verifyURL)
		if err != nil || target.RawQuery != "" || target.Scheme != "https" || vorigin != origin {
			return out, invalidVault
		}
		if !validIdentityContract(verifyMethod, verifyStatus, verifyBodyPath, verifyExpected, strict) {
			return out, invalidVault
		}
	} else if autoVerify {
		return out, invalidVault
	}
	return db.VaultOriginInput{
		Origin: origin, Host: host, HostOnly: hostOnly,
		AuthHeaders: strings.Join(headers, ","), IgnoreCookies: strings.Join(ignored, ","),
		VerifyURL: verifyURL, VerifyMethod: verifyMethod, VerifyStatus: verifyStatus,
		VerifyBodyPath: verifyBodyPath, VerifyExpected: verifyExpected,
		VerifyTTLSeconds: verifyTTL, AutoVerify: autoVerify,
	}, nil
}

var originAllowedFields = map[string]bool{
	"origin": true, "host_only": true, "auth_headers": true, "ignore_cookies": true,
	"verify_url": true, "verify_method": true, "verify_status": true, "verify_body_path": true,
	"verify_expected": true, "verify_ttl_seconds": true, "auto_verify": true,
}

var denylistAllowedFields = map[string]bool{
	"pattern": true, "exact_host": true, "note": true,
}

func buildVaultDenylistInput(fields map[string]json.RawMessage, existing *db.VaultDenylistEntry) (db.VaultDenylistInput, error) {
	var out db.VaultDenylistInput
	patternRaw := ""
	exactHost := false
	note := ""
	if existing != nil {
		patternRaw = existing.Pattern
		exactHost = existing.MatchKind == av.DenyExactHost
		note = existing.Note
	}
	if raw, ok := fields["pattern"]; ok {
		if err := json.Unmarshal(raw, &patternRaw); err != nil {
			return out, invalidVault
		}
	} else if existing == nil {
		return out, invalidVault
	}
	if raw, ok := fields["exact_host"]; ok {
		if err := json.Unmarshal(raw, &exactHost); err != nil {
			return out, invalidVault
		}
	}
	if raw, ok := fields["note"]; ok {
		if err := json.Unmarshal(raw, &note); err != nil {
			return out, invalidVault
		}
	}
	note = strings.TrimSpace(note)
	if len([]rune(note)) > 256 {
		return out, invalidVault
	}
	for _, r := range note {
		if r < 0x20 || r == 0x7f {
			return out, invalidVault
		}
	}
	matchKind, normalized, display, err := av.ParseDenylistPattern(patternRaw, exactHost)
	if err != nil {
		return out, invalidVault
	}
	return db.VaultDenylistInput{
		Pattern:    display,
		MatchKind:  matchKind,
		Normalized: normalized,
		Note:       note,
	}, nil
}

// markAcquisitionDecisions records the server-side decision capability. It
// mirrors the write transaction gates; clients must not infer it from a list
// response they can read.
func (c *vaultCall) markAcquisitionDecisions(list []db.VaultAcquisition) {
	taskActive := c.task.ID == 0 || (!c.task.Ended && (c.task.Deadline == nil || c.now.Before(*c.task.Deadline)))
	for i := range list {
		a := &list[i]
		a.CanDecide = c.manage && a.Owner == c.user && c.service.isAdmin(a.Owner) && taskActive &&
			a.Status == "pending" && a.ExpiresAt.After(c.now)
	}
}

// readLive handles live-only read actions. handled=false falls through to the
// original read switch.
func (c *vaultCall) readLive(r *http.Request) (reply any, handled bool, err error) {
	if !c.service.live && (c.action == "origins" || c.action == "denylist" || c.action == "acquisitions" || c.action == "policy" || c.action == "pending_acquisitions") {
		return nil, true, missingVault
	}
	switch c.action {
	case "origins":
		if !c.service.isAdmin(c.user) {
			return nil, true, deniedVault
		}
		list, err := db.ListVaultOrigins(c.ctx, c.tx, c.user)
		if err != nil {
			return nil, true, err
		}
		return vaultResponse{"synthetic": !c.service.live, "live": c.service.live, "origins": list}, true, nil
	case "denylist":
		if !c.service.isAdmin(c.user) {
			return nil, true, deniedVault
		}
		list, err := db.ListVaultDenylist(c.ctx, c.tx, c.user)
		if err != nil {
			return nil, true, err
		}
		return vaultResponse{"synthetic": !c.service.live, "live": c.service.live, "denylist": list}, true, nil
	case "pending_acquisitions":
		if !c.service.isAdmin(c.user) {
			return nil, true, deniedVault
		}
		query := r.URL.Query()
		if len(query["cursor"]) > 1 {
			return nil, true, invalidVault
		}
		page, err := db.ListOwnerPendingVaultAcquisitionsPage(c.ctx, c.tx, c.user, query.Get("cursor"))
		if err != nil {
			if strings.Contains(err.Error(), "cursor") {
				return nil, true, invalidVault
			}
			return nil, true, err
		}
		c.markAcquisitionDecisions(page.Items)
		resp := vaultResponse{"pending": page.Items, "count": len(page.Items), "total": page.Total}
		if page.Next != "" {
			resp["next"] = page.Next
		}
		return resp, true, nil
	case "acquisitions":
		query := r.URL.Query()
		if len(query["cursor"]) > 1 || len(query["pending"]) > 1 {
			return nil, true, invalidVault
		}
		pendingOnly := query.Get("pending") == "1"
		page, err := db.ListVaultAcquisitionsPage(c.ctx, c.tx, c.task.ID, pendingOnly, query.Get("cursor"))
		if err != nil {
			if strings.Contains(err.Error(), "cursor") {
				return nil, true, invalidVault
			}
			return nil, true, err
		}
		if pendingOnly {
			c.markAcquisitionDecisions(page.Items)
		}
		resp := vaultResponse{"acquisitions": page.Items, "total": page.Total}
		if pendingOnly {
			resp["count"] = len(page.Items)
			if page.Next != "" {
				resp["next"] = page.Next
			}
		}
		return resp, true, nil
	case "policy":
		p, err := db.VaultTaskPolicy(c.ctx, c.tx, c.task.ID)
		if err != nil {
			return nil, true, err
		}
		return vaultResponse{"auto_bind_vault_scope": c.service.effectiveAutoBind(p), "revision": p.Revision}, true, nil
	}
	return nil, false, nil
}

func (c *vaultCall) requireLive() error {
	if !c.service.live {
		return vaultError{409, "CHANNEL_UNSUPPORTED"}
	}
	return nil
}

func (c *vaultCall) collectDenylistAffectedTasks(matchKind, normalized string) error {
	rows, err := c.tx.QueryContext(c.ctx, `SELECT DISTINCT b.task_id, e.origin, e.host
 FROM task_auth_sessions b JOIN auth_vault_entries e ON e.id=b.entry_id
 WHERE b.revoked_at IS NULL AND b.binding_until>clock_timestamp() AND e.source_kind<>'synthetic'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[int64]bool{}
	for rows.Next() {
		var taskID int64
		var origin, host string
		if err := rows.Scan(&taskID, &origin, &host); err != nil {
			return err
		}
		if taskID > 0 && !seen[taskID] && av.DenylistRuleMatches(matchKind, normalized, origin, host) {
			seen[taskID] = true
			c.affected = append(c.affected, taskID)
		}
	}
	return rows.Err()
}

// changeLive handles live-specific write actions.
func (c *vaultCall) changeLive() (bool, vaultResponse, error) {
	switch c.action {
	case "origin_add", "origin_update", "origin_delete", "denylist_add", "denylist_update", "denylist_delete":
		if !c.service.isAdmin(c.user) {
			return true, nil, deniedVault
		}
		if err := c.requireLive(); err != nil {
			return true, nil, err
		}
	default:
		return false, nil, nil
	}
	ok := vaultResponse{"ok": true, "synthetic": false}
	switch c.action {
	case "denylist_add":
		fields, err := decodeStrictObject(c.body, denylistAllowedFields)
		if err != nil {
			return true, nil, err
		}
		in, err := buildVaultDenylistInput(fields, nil)
		if err != nil {
			return true, nil, err
		}
		rec, err := db.CreateVaultDenylist(c.ctx, c.tx, c.user, in)
		if err != nil {
			return true, nil, err
		}
		if err := c.collectDenylistAffectedTasks(rec.MatchKind, rec.Normalized); err != nil {
			return true, nil, err
		}
		c.invalidateExtract = true
		c.eid = ""
		ok["entry"] = rec
		return true, ok, nil
	case "denylist_update":
		did := c.eid
		existing, err := db.VaultDenylistByID(c.ctx, c.tx, c.user, did, true)
		if err != nil {
			return true, nil, err
		}
		if c.revision != existing.Revision {
			return true, nil, staleVault
		}
		fields, err := decodeStrictObject(c.body, denylistAllowedFields)
		if err != nil || len(fields) == 0 {
			return true, nil, invalidVault
		}
		in, err := buildVaultDenylistInput(fields, &existing)
		if err != nil {
			return true, nil, err
		}
		rec, err := db.UpdateVaultDenylist(c.ctx, c.tx, c.user, did, existing.Revision, in)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil, staleVault
		}
		if err != nil {
			return true, nil, err
		}
		if err := c.collectDenylistAffectedTasks(rec.MatchKind, rec.Normalized); err != nil {
			return true, nil, err
		}
		c.invalidateExtract = true
		c.eid = ""
		ok["entry"] = rec
		return true, ok, nil
	case "denylist_delete":
		did := c.eid
		existing, err := db.VaultDenylistByID(c.ctx, c.tx, c.user, did, true)
		if err != nil {
			return true, nil, err
		}
		if c.revision != existing.Revision {
			return true, nil, staleVault
		}
		deleted, err := db.DeleteVaultDenylist(c.ctx, c.tx, c.user, did, existing.Revision)
		if err != nil {
			return true, nil, err
		}
		if !deleted {
			return true, nil, staleVault
		}
		c.invalidateExtract = true
		c.eid = ""
		return true, ok, nil
	case "origin_add":
		fields, err := decodeStrictObject(c.body, originAllowedFields)
		if err != nil {
			return true, nil, err
		}
		in, err := buildVaultOriginInput(fields, nil, c.service.isStrictLive())
		if err != nil {
			return true, nil, err
		}
		var conflict bool
		if err := c.tx.QueryRowContext(c.ctx, `SELECT EXISTS(
 SELECT 1 FROM auth_vault_origins o JOIN users u ON u.id=o.owner_user_id
 WHERE o.owner_user_id<>$1 AND o.owner_user_id=ANY($2::bigint[]) AND u.disabled_at IS NULL
   AND (o.origin=$3 OR (o.host_only=true AND o.host=$4) OR ($5::boolean=true AND o.host=$4))
)`, c.user, c.service.adminIDs(), in.Origin, in.Host, in.HostOnly).Scan(&conflict); err != nil {
			return true, nil, err
		}
		if conflict {
			return true, nil, conflictVault
		}
		rec, err := db.CreateVaultOrigin(c.ctx, c.tx, c.user, in)
		if err != nil {
			return true, nil, err
		}
		c.invalidateExtract = true
		c.warmOrigin = rec.Origin
		c.eid = ""
		ok["origin"] = rec
		return true, ok, nil
	case "origin_update":
		oid := c.eid
		existing, err := db.VaultOriginByID(c.ctx, c.tx, c.user, oid, true)
		if err != nil {
			return true, nil, err
		}
		if c.revision != existing.Revision {
			return true, nil, staleVault
		}
		fields, err := decodeStrictObject(c.body, originAllowedFields)
		if err != nil {
			return true, nil, err
		}
		if len(fields) == 0 {
			return true, nil, invalidVault
		}
		in, err := buildVaultOriginInput(fields, &existing, c.service.isStrictLive())
		if err != nil {
			return true, nil, err
		}
		var conflict bool
		if err := c.tx.QueryRowContext(c.ctx, `SELECT EXISTS(
 SELECT 1 FROM auth_vault_origins o JOIN users u ON u.id=o.owner_user_id
 WHERE o.owner_user_id<>$1 AND o.owner_user_id=ANY($2::bigint[]) AND u.disabled_at IS NULL
   AND (o.origin=$3 OR (o.host_only=true AND o.host=$4) OR ($5::boolean=true AND o.host=$4))
)`, c.user, c.service.adminIDs(), in.Origin, in.Host, in.HostOnly).Scan(&conflict); err != nil {
			return true, nil, err
		}
		if conflict {
			return true, nil, conflictVault
		}
		rec, err := db.UpdateVaultOrigin(c.ctx, c.tx, c.user, oid, existing.Revision, in)
		if errors.Is(err, sql.ErrNoRows) {
			return true, nil, staleVault
		}
		if err != nil {
			return true, nil, err
		}
		c.invalidateExtract = true
		c.warmOrigin = rec.Origin
		c.eid = ""
		ok["origin"] = rec
		return true, ok, nil
	case "origin_delete":
		oid := c.eid
		existing, err := db.VaultOriginByID(c.ctx, c.tx, c.user, oid, true)
		if err != nil {
			return true, nil, err
		}
		if c.revision != existing.Revision {
			return true, nil, staleVault
		}
		deleted, err := db.DeleteVaultOrigin(c.ctx, c.tx, c.user, oid, existing.Revision)
		if err != nil {
			return true, nil, err
		}
		if !deleted {
			return true, nil, staleVault
		}
		c.invalidateExtract = true
		c.eid = ""
		return true, ok, nil
	}
	return true, ok, nil
}

// changeLiveCore handles the remaining live write actions that need the
// full action switch structure.
func (c *vaultCall) changeLiveCore() (handled bool, reply vaultResponse, err error) {
	switch c.action {
	case "edit", "acquire_approve", "acquire_deny", "policy_set":
	default:
		return false, nil, nil
	}
	if err := c.requireLive(); err != nil {
		return true, nil, err
	}
	switch c.action {
	case "policy_set":
		if !c.manage || !c.service.isAdmin(c.user) {
			return true, nil, deniedVault
		}
		fields, err := decodeStrictObject(c.body, map[string]bool{"auto_bind_vault_scope": true})
		if err != nil {
			return true, nil, err
		}
		raw, ok := fields["auto_bind_vault_scope"]
		if !ok {
			return true, nil, invalidVault
		}
		var auto bool
		if json.Unmarshal(raw, &auto) != nil {
			return true, nil, invalidVault
		}
		policy, err := db.SetVaultTaskPolicy(c.ctx, c.tx, c.task.ID, c.user, auto, c.revision)
		if errors.Is(err, db.ErrVaultPolicyConflict) {
			return true, nil, staleVault
		}
		if err != nil {
			return true, nil, err
		}
		return true, vaultResponse{"ok": true, "synthetic": false, "auto_bind_vault_scope": policy.AutoBindVaultScope, "revision": policy.Revision}, nil

	case "edit":
		e, err := db.VaultEntry(c.ctx, c.tx, c.eid, c.user, true, c.now)
		if err != nil {
			return true, nil, err
		}
		if !e.Live() || !c.service.isAdmin(e.Owner) {
			return true, nil, deniedVault
		}
		if c.revision != e.Revision {
			return true, nil, staleVault
		}
		if e.EndedAt != nil {
			return true, nil, conflictVault
		}
		switch e.State {
		case "pending", "verified", "stale", "suspended":
		default:
			return true, nil, conflictVault
		}
		fields, err := decodeStrictObject(c.body, map[string]bool{"label": true, "custody_mode": true, "source_task_id": true, "confirm_reuse": true})
		if err != nil || len(fields) == 0 {
			return true, nil, invalidVault
		}
		explicitConfirmReuse := false
		if raw, ok := fields["confirm_reuse"]; ok {
			if json.Unmarshal(raw, &explicitConfirmReuse) != nil {
				return true, nil, invalidVault
			}
		}
		label := e.Label
		if raw, ok := fields["label"]; ok {
			if json.Unmarshal(raw, &label) != nil || len([]rune(strings.TrimSpace(label))) > 128 {
				return true, nil, invalidVault
			}
			for _, r := range label {
				if r < 0x20 || r == 0x7f {
					return true, nil, invalidVault
				}
			}
			label = strings.TrimSpace(label)
		}
		mode := e.Mode
		source := e.Source
		if raw, ok := fields["custody_mode"]; ok {
			var next string
			if json.Unmarshal(raw, &next) != nil || next != "reusable" && next != "task_only" {
				return true, nil, invalidVault
			}
			if !e.Live() {
				return true, nil, invalidVault
			}
			mode = next
		}
		if raw, ok := fields["source_task_id"]; ok {
			var sid int64
			if json.Unmarshal(raw, &sid) != nil || sid <= 0 {
				return true, nil, invalidVault
			}
			if !e.Live() {
				return true, nil, invalidVault
			}
			source = sid
		}
		if mode == "task_only" {
			if source <= 0 {
				return true, nil, invalidVault
			}
			var exists bool
			if err := c.tx.QueryRowContext(c.ctx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL
 AND status NOT IN ('done','failed','timeout'))`, source).Scan(&exists); err != nil {
				return true, nil, err
			}
			if !exists {
				return true, nil, invalidVault
			}
			view, manage, err := c.service.access(c.ctx, c.tx, c.user, source)
			if err != nil {
				return true, nil, err
			}
			if !view || !manage {
				return true, nil, deniedVault
			}
			allowed, err := db.VaultTaskHostAllowed(c.ctx, c.tx, source, e.Host)
			if err != nil {
				return true, nil, err
			}
			if !allowed {
				return true, nil, deniedVault
			}
		} else {
			source = 0
		}
		bindingChanged := mode != e.Mode || (mode == "task_only" && source != e.Source)
		rewrote := false
		if bindingChanged && e.Present {
			ok, err := db.RewriteVaultCredentialBinding(c.ctx, c.tx, e, mode, source)
			if err != nil {
				return true, nil, err
			}
			if !ok {
				return true, nil, vaultError{409, "MATERIAL_UNAVAILABLE"}
			}
			rewrote = true
		}
		var sourceArg any
		if mode == "task_only" {
			sourceArg = source
		}
		// RewriteVaultCredentialBinding bumps the version epoch, which fires the
		// transition trigger and already increments entries.revision. Increment
		// only when no rewrite happened, and always return the committed value.
		// Classifying an entry for storage never approves delegation. The
		// owner must confirm the current verified version explicitly.
		confirmReuse := explicitConfirmReuse
		if confirmReuse {
			if mode != "reusable" || bindingChanged {
				return true, nil, invalidVault
			}
			if !e.ReuseReviewRequired || !e.Present || e.State != "verified" || e.Reassess(c.now, av.Outcome{}).State != "verified" {
				return true, nil, conflictVault
			}
		}
		if !bindingChanged && !confirmReuse && label == e.Label {
			c.auditAction = "edit_unchanged"
			return true, vaultResponse{"ok": true, "synthetic": false, "entry": e}, nil
		}
		var newRevision int64
		if err := c.tx.QueryRowContext(c.ctx, `UPDATE auth_vault_entries SET label=$2,custody_mode=$3,source_task_id=$4,
 reuse_approved_version=CASE WHEN $3='task_only' THEN NULL WHEN $6 THEN current_version ELSE reuse_approved_version END,
 revision=revision+CASE WHEN $5 THEN 0 ELSE 1 END WHERE id=$1
 AND (NOT $6 OR EXISTS(SELECT 1 FROM auth_vault_versions v
 WHERE v.entry_id=$1 AND v.version=auth_vault_entries.current_version AND v.revoked_at IS NULL
 AND v.state='verified' AND LEAST(v.credential_expires_at,v.retain_until,v.verification_due_at,v.login_until)>clock_timestamp()))
 RETURNING revision`,
			e.ID, label, mode, sourceArg, rewrote, confirmReuse).Scan(&newRevision); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return true, nil, conflictVault
			}
			return true, nil, err
		}
		if confirmReuse {
			c.auditAction = "reuse_confirmed"
			e.ReuseReviewRequired = false
		} else if mode == "task_only" {
			e.ReuseReviewRequired = false
		} else if bindingChanged {
			e.ReuseReviewRequired = true
		}
		e.Label, e.Mode, e.Source, e.Revision = label, mode, source, newRevision
		if mode == "task_only" {
			if _, err := c.tx.ExecContext(c.ctx, `UPDATE auth_vault_acquisitions SET status='cancelled',decided_at=now()
 WHERE entry_id=$1 AND status='pending'`, e.ID); err != nil {
				return true, nil, err
			}
			// Narrowing custody invalidates every other task's live binding.
			rows, err := c.tx.QueryContext(c.ctx, `UPDATE task_auth_sessions SET revoked_at=now()
 WHERE entry_id=$1 AND revoked_at IS NULL AND task_id<>$2 RETURNING task_id`, e.ID, source)
			if err != nil {
				return true, nil, err
			}
			for rows.Next() {
				var tid int64
				if err := rows.Scan(&tid); err != nil {
					rows.Close()
					return true, nil, err
				}
				c.affected = append(c.affected, tid)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return true, nil, err
			}
			rows.Close()
		}
		return true, vaultResponse{"ok": true, "synthetic": false, "entry": e}, nil

	case "acquire_approve", "acquire_deny":
		if !c.manage {
			return true, nil, deniedVault
		}
		if c.task.ID > 0 && (c.task.Ended || (c.task.Deadline != nil && !c.now.Before(*c.task.Deadline))) {
			return true, nil, conflictVault
		}
		// Re-read permission in this transaction right before deciding so a
		// revocation or expiry committed since the outer check is enforced.
		if view, manage, err := c.service.access(c.ctx, c.tx, c.user, c.task.ID); err != nil {
			return true, nil, err
		} else if !view || !manage {
			return true, nil, deniedVault
		}
		a, err := db.LockVaultAcquisition(c.ctx, c.tx, c.task.ID, c.aid)
		if err != nil {
			return true, nil, err
		}
		c.eid = a.EntryID
		if a.Status != "pending" {
			return true, nil, conflictVault
		}
		if a.Status == "pending" && !a.ExpiresAt.After(c.now) {
			return true, nil, conflictVault
		}
		var owner int64
		if err := c.tx.QueryRowContext(c.ctx, "SELECT owner_user_id FROM auth_vault_entries WHERE id=$1", a.EntryID).Scan(&owner); err != nil {
			return true, nil, err
		}
		if owner != c.user || !c.service.isAdmin(owner) {
			return true, nil, deniedVault
		}
		if c.action == "acquire_deny" {
			res, err := c.tx.ExecContext(c.ctx, `UPDATE auth_vault_acquisitions SET status='denied',decided_by=$2,decided_at=clock_timestamp()
 WHERE id=$1 AND status='pending' AND expires_at>clock_timestamp()`, a.ID, c.user)
			if err != nil {
				return true, nil, err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return true, nil, conflictVault
			}
			return true, vaultResponse{"ok": true, "synthetic": false, "status": "denied"}, nil
		}
		// Approve: operator confirms the exact entry, alias and bound window.
		fields := map[string]json.RawMessage{}
		if len(bytes.TrimSpace(c.body)) > 0 {
			fields, err = decodeStrictObject(c.body, map[string]bool{"session_key": true})
			if err != nil {
				return true, nil, err
			}
		}
		key := a.SessionKey
		if raw, ok := fields["session_key"]; ok {
			if json.Unmarshal(raw, &key) != nil || !av.ValidKey(key) {
				return true, nil, invalidVault
			}
		}
		e, err := db.VaultEntry(c.ctx, c.tx, a.EntryID, c.user, true, c.now)
		if err != nil {
			return true, nil, err
		}
		if !e.Live() || e.Mode != "reusable" || e.ReuseReviewRequired || !c.service.isAdmin(e.Owner) {
			return true, nil, conflictVault
		}
		if e.Version != a.Version {
			return true, nil, staleVault
		}
		inScope, err := c.service.allowedInTask(c.ctx, c.tx, c.task, e)
		if err != nil {
			return true, nil, err
		}
		if !inScope {
			return true, nil, vaultError{409, "SCOPE_DENIED"}
		}
		e.Project(c.task, c.now)
		if !e.CanBind || e.State != "verified" {
			reason := e.Reason
			if reason == "" || reason == "OK" {
				reason = "VERIFICATION_REQUIRED"
			}
			return true, nil, vaultError{409, reason}
		}
		until := e.RetainUntil
		if e.Expires.Before(until) {
			until = e.Expires
		}
		if e.LoginUntil != nil && e.LoginUntil.Before(until) {
			until = *e.LoginUntil
		}
		if c.task.Deadline != nil && c.task.Deadline.Before(until) {
			until = *c.task.Deadline
		}
		if !until.After(c.now) {
			return true, nil, conflictVault
		}
		if _, err := c.tx.ExecContext(c.ctx, "UPDATE task_auth_sessions SET revoked_at=now() WHERE task_id=$1 AND revoked_at IS NULL AND binding_until<=now()", c.task.ID); err != nil {
			return true, nil, err
		}
		bindingID := uuid.NewString()
		res, err := c.tx.ExecContext(c.ctx, `INSERT INTO task_auth_sessions(id,task_id,entry_id,material_version,session_key,granted_by,binding_until)
 SELECT $1,$2,$3,$4,$5,$6,$7 WHERE $7::timestamptz>clock_timestamp()`, bindingID, c.task.ID, e.ID, e.Version, key, c.user, until)
		if err != nil {
			return true, nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return true, nil, conflictVault
		}
		res, err = c.tx.ExecContext(c.ctx, `UPDATE auth_vault_acquisitions SET status='approved',binding_id=$2,decided_by=$3,decided_at=clock_timestamp()
 WHERE id=$1 AND status='pending' AND expires_at>clock_timestamp()`, a.ID, bindingID, c.user)
		if err != nil {
			return true, nil, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return true, nil, conflictVault
		}
		return true, vaultResponse{"ok": true, "synthetic": false, "status": "approved", "session_key": key, "binding_id": bindingID, "binding_until": until}, nil
	}
	return true, nil, nil
}
