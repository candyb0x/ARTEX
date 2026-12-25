package server

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/Autumn-27/artex/traffic"
	"github.com/google/uuid"
)

const vaultIngestWorkers = 4

// The offline feature and instance-wide isolation are separate choices.
// No setting is inferred from historical database contents.
type vaultService struct {
	pg                    *db.DB
	traffic               *traffic.Traffic
	enabled               bool
	isolated              bool
	live                  bool
	strict                bool
	adminsMu              sync.RWMutex
	admins                map[int64]bool
	explicitAdmins        bool
	defaultOwner          int64
	observations          chan traffic.ProtectedObservation
	ingest                chan traffic.AuthTraffic
	autoVerifyCh          chan autoVerifyJob
	autoOnce              sync.Once
	wg                    sync.WaitGroup
	extractMu             sync.Mutex
	extractCache          map[string]extractDecision
	extractEpoch          atomic.Uint64
	extractRefreshSet     map[string]uint64
	extractRefreshWG      sync.WaitGroup
	extractRefreshMax     int
	extractRefreshTimeout time.Duration
	extractAllowedFn      func(context.Context, string, string, []int64) (bool, error)
	extractConfigsFn      func(context.Context, string, string) ([]ingestConfig, error)
	denylistMu            sync.Mutex
	denylistRules         []av.DenylistRule
	denylistUntil         time.Time
	denylistEpoch         atomic.Uint64
	denylistLoaded        bool
	denylistLoadFn        func(context.Context, []int64) ([]av.DenylistRule, error)
	upstream              atomic.Pointer[url.URL]
	upstreamBad           atomic.Bool
	httpState             vaultHTTPState
	dropped               atomic.Uint64
	queueFull             atomic.Uint64
	permissionUnknown     atomic.Uint64
	writeErrors           atomic.Uint64
	lastLoggedDropped     atomic.Uint64
	started               atomic.Bool
	running               atomic.Bool
	loops                 atomic.Int32
	lifecycle             atomic.Uint64
	lifecycleMu           sync.Mutex
	cleanup               vaultCleanupState
}

type vaultCleanupSnapshot struct {
	LastAttempt   time.Time
	LastSuccess   time.Time
	Failures      uint64
	Degraded      bool
	FailureReason string
	RunActive     bool
	RunSettled    bool
	RunSuccess    bool
	RunFailed     bool
}

type vaultCleanupState struct {
	mu            sync.Mutex
	lastAttempt   time.Time
	lastSuccess   time.Time
	failures      uint64
	degraded      bool
	failureReason string
	currentGen    uint64
	runActive     bool
	runSettled    bool
	runSuccess    bool
	runFailed     bool
}

var vaultCleanupSweep = func(ctx context.Context, pg *db.DB) error { return pg.SweepVault(ctx) }

func (c *vaultCleanupState) beginLifecycle(gen uint64) {
	c.mu.Lock()
	c.currentGen = gen
	c.runActive = true
	c.runSettled = false
	c.runSuccess = false
	c.runFailed = false
	c.degraded = false
	c.failureReason = ""
	c.mu.Unlock()
}

func (c *vaultCleanupState) endLifecycle(gen uint64) {
	c.mu.Lock()
	if c.currentGen == gen {
		c.runActive = false
		c.runSuccess = false
	}
	c.mu.Unlock()
}

func (c *vaultCleanupState) snapshot() vaultCleanupSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return vaultCleanupSnapshot{
		LastAttempt: c.lastAttempt, LastSuccess: c.lastSuccess, Failures: c.failures,
		Degraded: c.degraded, FailureReason: c.failureReason, RunActive: c.runActive,
		RunSettled: c.runSettled, RunSuccess: c.runSuccess, RunFailed: c.runFailed,
	}
}

func vaultFailureClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "storage_error"
	}
}

func (c *vaultCleanupState) sweep(ctx context.Context, pg *db.DB) error {
	c.mu.Lock()
	gen := c.currentGen
	c.mu.Unlock()
	return c.sweepFor(ctx, pg, gen)
}

func (c *vaultCleanupState) sweepFor(ctx context.Context, pg *db.DB, gen uint64) error {
	now := time.Now().UTC()
	c.mu.Lock()
	if c.currentGen != gen {
		c.mu.Unlock()
		// A late callback from a stopped generation must not alter new state.
		return nil
	}
	c.lastAttempt = now
	c.mu.Unlock()
	var err error
	if pg == nil {
		err = errors.New("vault database unavailable")
	} else {
		err = vaultCleanupSweep(ctx, pg)
	}
	if err != nil {
		// Shutdown cancellation is not a storage failure; keep last state.
		if errors.Is(err, context.Canceled) {
			return err
		}
		reason := vaultFailureClass(err)
		c.mu.Lock()
		if c.currentGen == gen {
			c.failures++
			c.degraded = true
			c.failureReason = reason
			c.runSettled = true
			c.runSuccess = false
			c.runFailed = true
		}
		c.mu.Unlock()
		slog.Error("vault retention sweep failed", "reason", reason)
		return err
	}
	c.mu.Lock()
	if c.currentGen == gen {
		c.lastSuccess = now
		c.degraded = false
		c.failureReason = ""
		c.runSettled = true
		c.runSuccess = true
		c.runFailed = false
	}
	c.mu.Unlock()
	return nil
}

type vaultMetricsSnapshot struct {
	QueueFull         uint64 `json:"queue_full"`
	PermissionUnknown uint64 `json:"permission_unknown"`
	WriteErrors       uint64 `json:"write_errors"`
	CleanupFailures   uint64 `json:"cleanup_failures"`
	Dropped           uint64 `json:"dropped"`
	IngestQueue       int    `json:"ingest_queue"`
	ObservationQueue  int    `json:"observation_queue"`
	AutoVerifyQueue   int    `json:"auto_verify_queue"`
}

func (v *vaultService) metricsSnapshot() vaultMetricsSnapshot {
	if v == nil {
		return vaultMetricsSnapshot{}
	}
	return vaultMetricsSnapshot{
		QueueFull: v.queueFull.Load(), PermissionUnknown: v.permissionUnknown.Load(),
		WriteErrors: v.writeErrors.Load(), CleanupFailures: v.cleanup.snapshot().Failures,
		Dropped: v.dropped.Load(), IngestQueue: len(v.ingest), ObservationQueue: len(v.observations),
		AutoVerifyQueue: len(v.autoVerifyCh),
	}
}

func (v *vaultService) recordQueueFull() {
	v.dropped.Add(1)
	v.queueFull.Add(1)
}

// vaultMaintenance runs only the retention sweep. It is used when the vault is
// off so closing the feature does not stop retention obligations, without
// enabling any observer, verifier or business API.
type vaultMaintenance struct {
	pg          *db.DB
	started     atomic.Bool
	running     atomic.Bool
	lifecycleMu sync.Mutex
	cleanup     vaultCleanupState
	loops       atomic.Int32
	lifecycle   atomic.Uint64
	wg          sync.WaitGroup
}

func newVaultMaintenance(pg *db.DB) *vaultMaintenance {
	return &vaultMaintenance{pg: pg}
}

func startVaultMaintenance(ctx context.Context, pg *db.DB) *vaultMaintenance {
	if pg == nil {
		return nil
	}
	m := &vaultMaintenance{pg: pg}
	m.start(ctx)
	return m
}

func (m *vaultMaintenance) start(ctx context.Context) {
	if m == nil || m.pg == nil {
		return
	}
	m.lifecycleMu.Lock()
	if m.running.Load() {
		m.lifecycleMu.Unlock()
		return
	}
	m.started.Store(true)
	m.running.Store(true)
	m.loops.Add(1)
	gen := m.lifecycle.Add(1)
	m.cleanup.beginLifecycle(gen)
	m.wg.Add(1)
	m.lifecycleMu.Unlock()
	go func() {
		defer m.wg.Done()
		defer m.running.Store(false)
		defer m.cleanup.endLifecycle(gen)
		m.runFor(ctx, gen)
	}()
}

func (m *vaultMaintenance) run(ctx context.Context) {
	gen := m.lifecycle.Add(1)
	m.cleanup.beginLifecycle(gen)
	defer m.cleanup.endLifecycle(gen)
	m.runFor(ctx, gen)
}

func (m *vaultMaintenance) runFor(ctx context.Context, gen uint64) {
	m.sweepOnceFor(ctx, gen)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sweepOnceFor(ctx, gen)
		}
	}
}

func (m *vaultMaintenance) sweepOnce(ctx context.Context) {
	m.sweepOnceFor(ctx, m.lifecycle.Load())
}

func (m *vaultMaintenance) sweepOnceFor(ctx context.Context, gen uint64) {
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = m.cleanup.sweepFor(work, m.pg, gen)
}

func (m *vaultMaintenance) wait() {
	if m != nil {
		m.wg.Wait()
	}
}

func (v *vaultService) protectsInstance() bool { return v != nil && v.isolated }

// restrictsRaw reports whether raw traffic capture, LLM recording, evidence
// exports and archives are disabled instance-wide. Practical live mode keeps
// ARTEX's normal workflow active (redacting vault auth headers before storage),
// whereas isolated, locked and live_strict enforce zero-trace isolation.
func (v *vaultService) restrictsRaw() bool { return v != nil && (v.isolated || v.strict) }

func (v *vaultService) isStrictLive() bool { return v != nil && v.live && v.strict }

// selectTrafficStore is the single manager storage selector for all vault modes.
// Protected/isolated modes use OpenProtected; strict live uses zero-persistence
// OpenPrivate; ordinary live runs auth capture on a decoupled parallel sidechain
// and keeps the primary traffic recorder running normally; off and synthetic
// likewise keep the standard traffic recorder untouched.
func selectTrafficStore(v *vaultService) (func(string, string) (*traffic.Traffic, error), string) {
	if v.protectsInstance() {
		return traffic.OpenProtected, "protected-traffic"
	}
	if v.restrictsRaw() {
		return traffic.OpenPrivate, "vault-traffic"
	}
	return traffic.Open, "traffic"
}

func (v *vaultService) isAdmin(user int64) bool {
	if v == nil || user <= 0 {
		return false
	}
	v.adminsMu.RLock()
	ok := v.admins[user]
	explicit := v.explicitAdmins
	empty := len(v.admins) == 0
	v.adminsMu.RUnlock()
	if ok || explicit || !empty || v.pg == nil {
		return ok
	}
	v.refreshDefaultAdmins(context.Background())
	v.adminsMu.RLock()
	ok = v.admins[user]
	v.adminsMu.RUnlock()
	return ok
}

func (v *vaultService) adminIDs() []int64 {
	if v == nil {
		return nil
	}
	v.adminsMu.RLock()
	explicit := v.explicitAdmins
	empty := len(v.admins) == 0
	if !empty || explicit || v.pg == nil {
		ids := make([]int64, 0, len(v.admins))
		for id := range v.admins {
			if id > 0 {
				ids = append(ids, id)
			}
		}
		v.adminsMu.RUnlock()
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		return ids
	}
	v.adminsMu.RUnlock()
	v.refreshDefaultAdmins(context.Background())
	v.adminsMu.RLock()
	ids := make([]int64, 0, len(v.admins))
	for id := range v.admins {
		if id > 0 {
			ids = append(ids, id)
		}
	}
	v.adminsMu.RUnlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func (v *vaultService) resolveDefaultOwner(ctx context.Context) int64 {
	if v == nil {
		return 0
	}
	v.adminsMu.RLock()
	owner := v.defaultOwner
	explicit := v.explicitAdmins
	if owner == 0 && len(v.admins) > 0 {
		ids := make([]int64, 0, len(v.admins))
		for id := range v.admins {
			if id > 0 {
				ids = append(ids, id)
			}
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		if len(ids) > 0 {
			owner = ids[0]
		}
	}
	v.adminsMu.RUnlock()
	if owner > 0 || explicit || v.pg == nil {
		return owner
	}
	v.refreshDefaultAdmins(ctx)
	v.adminsMu.RLock()
	owner = v.defaultOwner
	v.adminsMu.RUnlock()
	return owner
}

func (v *vaultService) refreshDefaultAdmins(ctx context.Context) {
	if v == nil || v.pg == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rows, err := v.pg.QueryContext(qctx, `SELECT id, is_break_glass FROM users WHERE disabled_at IS NULL ORDER BY is_break_glass DESC, id ASC`)
	if err != nil {
		return
	}
	defer rows.Close()
	var breakGlass []int64
	var firstActive int64
	for rows.Next() {
		var id int64
		var bg bool
		if err := rows.Scan(&id, &bg); err != nil || id <= 0 {
			continue
		}
		if firstActive == 0 {
			firstActive = id
		}
		if bg {
			breakGlass = append(breakGlass, id)
		}
	}
	chosen := breakGlass
	if len(chosen) == 0 && firstActive > 0 {
		chosen = []int64{firstActive}
	}
	if len(chosen) == 0 {
		return
	}
	v.adminsMu.Lock()
	if !v.explicitAdmins && len(v.admins) == 0 {
		if v.admins == nil {
			v.admins = map[int64]bool{}
		}
		for _, id := range chosen {
			v.admins[id] = true
		}
		v.defaultOwner = chosen[0]
	}
	v.adminsMu.Unlock()
}

func vaultModeFromEnv() string {
	mode := strings.TrimSpace(os.Getenv("ARTEX_AUTH_VAULT"))
	if mode == "" {
		return "live"
	}
	return mode
}

// effectiveAutoBind returns the active auto_bind_vault_scope setting for a
// task. In default live mode (non-strict), tasks auto-bind eligible vault
// sessions by default unless an explicit policy row turned it off; strict mode
// keeps manual approval by default.
func (v *vaultService) effectiveAutoBind(p db.VaultPolicy) bool {
	if v == nil || !v.enabled || !v.live {
		return false
	}
	if p.Revision > 0 {
		return p.AutoBindVaultScope
	}
	return !v.strict
}

func openVault(pg *db.DB) (*vaultService, error) {
	mode := vaultModeFromEnv()
	switch mode {
	case "off":
		return nil, nil
	case "locked", "synthetic", "isolated", "live", "live_strict":
	default:
		return nil, errors.New("unsupported ARTEX_AUTH_VAULT mode")
	}
	v := &vaultService{pg: pg, enabled: mode != "locked", isolated: mode == "isolated" || mode == "locked", live: mode == "live" || mode == "live_strict", strict: mode == "live_strict", admins: map[int64]bool{}, observations: make(chan traffic.ProtectedObservation, 256), ingest: make(chan traffic.AuthTraffic, 512), autoVerifyCh: make(chan autoVerifyJob, 64), extractCache: map[string]extractDecision{}, extractRefreshSet: map[string]uint64{}}
	if v.enabled {
		if pg == nil {
			return nil, errors.New("vault database unavailable")
		}
		rawAdmins := strings.TrimSpace(os.Getenv("ARTEX_AUTH_VAULT_ADMINS"))
		if rawAdmins != "" {
			v.explicitAdmins = true
			for _, value := range strings.Split(rawAdmins, ",") {
				id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
				if err != nil || id <= 0 {
					return nil, errors.New("ARTEX_AUTH_VAULT_ADMINS requires explicit positive user IDs")
				}
				var active bool
				if err := pg.QueryRow("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND disabled_at IS NULL)", id).Scan(&active); err != nil || !active {
					return nil, errors.New("vault administrator unavailable")
				}
				v.admins[id] = true
				if v.defaultOwner == 0 {
					v.defaultOwner = id
				}
			}
		} else {
			v.refreshDefaultAdmins(context.Background())
		}
	}
	return v, nil
}

func (v *vaultService) hideRoute(pattern string) bool {
	if !v.restrictsRaw() || !hiddenInVault(pattern) {
		return false
	}
	// Live mode leaves the separate browser and static account UI intact.
	_, path, _ := strings.Cut(pattern, " ")
	return v.isolated || (!strings.HasPrefix(path, "/api/browser") && !strings.Contains(path, "/credentials"))
}

func hiddenInVault(pattern string) bool {
	_, p, _ := strings.Cut(pattern, " ")
	return strings.HasPrefix(p, "/api/traffic") || strings.HasPrefix(p, "/api/browser") ||
		strings.HasPrefix(p, "/api/llm/records") || strings.HasPrefix(p, "/api/task-archives") ||
		strings.Contains(p, "/archive") || strings.Contains(p, "/credentials") ||
		strings.Contains(p, "/findings/{id}/traffic") || p == "/api/exploration/findings/export"
}

func (v *vaultService) observe(o traffic.ProtectedObservation) {
	if !v.enabled || !v.protectsInstance() {
		return
	}
	select {
	case v.observations <- o:
	default:
		v.recordQueueFull()
	}
}
func (v *vaultService) start(ctx context.Context) {
	if v == nil {
		return
	}
	v.lifecycleMu.Lock()
	if v.running.Load() {
		v.lifecycleMu.Unlock()
		return
	}
	v.started.Store(true)
	v.running.Store(true)
	gen := v.lifecycle.Add(1)
	v.cleanup.beginLifecycle(gen)
	v.wg.Add(1)
	v.lifecycleMu.Unlock()
	go func() {
		defer v.wg.Done()
		defer v.running.Store(false)
		defer v.cleanup.endLifecycle(gen)
		v.runFor(ctx, gen)
	}()
}

func (v *vaultService) wait() {
	if v == nil {
		return
	}
	v.wg.Wait()
	v.extractRefreshWG.Wait()
}

func (v *vaultService) run(ctx context.Context) {
	gen := v.lifecycle.Add(1)
	v.cleanup.beginLifecycle(gen)
	defer v.cleanup.endLifecycle(gen)
	v.runFor(ctx, gen)
}

func (v *vaultService) runFor(ctx context.Context, gen uint64) {
	v.loops.Add(1)
	v.running.Store(true)
	defer v.running.Store(false)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	if !v.enabled {
		// Locked/disabled mode performs retention maintenance only: no
		// observers, automatic verification, ingest or business workers.
		v.maintainFor(ctx, gen)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				v.maintainFor(ctx, gen)
			}
		}
	}
	v.autoOnce.Do(func() {
		for i := 0; i < 2; i++ {
			v.wg.Add(1)
			go func() {
				defer v.wg.Done()
				v.autoVerifyWorker(ctx)
			}()
		}
	})
	// Parallel ingest worker pool: denylist filtering, credential parsing,
	// encryption and PostgreSQL writes run concurrently off both the proxy
	// monitoring chain and the vault retention ticker.
	var ingestWG sync.WaitGroup
	if v.live {
		for i := 0; i < vaultIngestWorkers; i++ {
			ingestWG.Add(1)
			go func() {
				defer ingestWG.Done()
				for {
					select {
					case <-ctx.Done():
						return
					case e := <-v.ingest:
						work, cancel := context.WithTimeout(ctx, 15*time.Second)
						if err := v.ingestExchange(work, e); err != nil {
							v.dropped.Add(1)
							v.writeErrors.Add(1)
							slog.Warn("vault ingest skipped", "reason", errorCode(err))
						}
						cancel()
					}
				}
			}()
		}
	}
	defer ingestWG.Wait()
	v.maintainFor(ctx, gen)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v.maintainFor(ctx, gen)
		case o := <-v.observations:
			id, err := strconv.ParseInt(o.TaskID, 10, 64)
			event, uuidErr := uuid.Parse(o.EventID)
			write, cancel := context.WithTimeout(ctx, 2*time.Second)
			if err != nil || uuidErr != nil || v.pg.RecordAuthObservation(write, id, event, o.ObservedAt, o.HasCookie, o.HasAuthorization, o.SetsCookie) != nil {
				v.dropped.Add(1)
				v.writeErrors.Add(1)
			}
			cancel()
		}
	}
}

func (v *vaultService) maintain(ctx context.Context) {
	v.maintainFor(ctx, v.lifecycle.Load())
}

func (v *vaultService) maintainFor(ctx context.Context, gen uint64) {
	if current := v.dropped.Load(); current > v.lastLoggedDropped.Load() {
		previous := v.lastLoggedDropped.Swap(current)
		slog.Warn("vault observations dropped", "total", current, "delta", current-previous)
	}
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = v.cleanup.sweepFor(work, v.pg, gen)
}
