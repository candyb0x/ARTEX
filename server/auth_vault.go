package server

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strconv"
	"strings"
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
	dropped      atomic.Uint64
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
		v.dropped.Add(1)
	}
}
func (v *vaultService) run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	v.maintain(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v.maintain(ctx)
		case o := <-v.observations:
			id, err := strconv.ParseInt(o.TaskID, 10, 64)
			event, uuidErr := uuid.Parse(o.EventID)
			write, cancel := context.WithTimeout(ctx, 2*time.Second)
			if err != nil || uuidErr != nil || v.pg.RecordAuthObservation(write, id, event, o.ObservedAt, o.HasCookie, o.HasAuthorization, o.SetsCookie) != nil {
				v.dropped.Add(1)
			}
			cancel()
		}
	}
}
func (v *vaultService) maintain(ctx context.Context) {
	if n := v.dropped.Swap(0); n > 0 {
		slog.Warn("vault observations dropped", "count", n)
	}
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := v.pg.SweepVault(work); err != nil && ctx.Err() == nil {
		slog.Error("vault observation cleanup pending")
	}
}
