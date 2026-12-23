package server

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/google/uuid"
)

// The offline feature and instance-wide isolation are separate choices.
// No setting is inferred from historical database contents.
type vaultService struct {
	pg           *db.DB
	enabled      bool
	isolated     bool
	admins       map[int64]bool
	observations chan traffic.ProtectedObservation
	wg           sync.WaitGroup
	dropped      atomic.Uint64
	queueFull    atomic.Uint64

	writeErrors       atomic.Uint64
	lastLoggedDropped atomic.Uint64
	started           atomic.Bool
	running           atomic.Bool
	loops             atomic.Int32
	lifecycle         atomic.Uint64
	lifecycleMu       sync.Mutex
	cleanup           vaultCleanupState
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

func openVault(pg *db.DB) (*vaultService, error) {
	mode := os.Getenv("ARTEX_AUTH_VAULT")
	switch mode {
	case "", "off":
		return nil, nil
	case "locked", "synthetic", "isolated":
	default:
		return nil, errors.New("unsupported ARTEX_AUTH_VAULT mode")
	}
	v := &vaultService{pg: pg, enabled: mode != "locked", isolated: mode != "synthetic", admins: map[int64]bool{}, observations: make(chan traffic.ProtectedObservation, 256)}
	if v.enabled {
		for _, value := range strings.Split(os.Getenv("ARTEX_AUTH_VAULT_ADMINS"), ",") {
			id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			if err != nil || id <= 0 {
				return nil, errors.New("ARTEX_AUTH_VAULT_ADMINS requires explicit positive user IDs")
			}
			var active bool
			if err := pg.QueryRow("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND disabled_at IS NULL)", id).Scan(&active); err != nil || !active {
				return nil, errors.New("vault administrator unavailable")
			}
			v.admins[id] = true
		}
	}
	return v, nil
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
		// observation handling or business workers.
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
