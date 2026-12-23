package db

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// AuthObservation is intentionally incapable of representing header values,
// URLs, arbitrary claims, external exchange IDs or response content.
type AuthObservation struct {
	EventID      string    `json:"event_id"`
	AuthKind     string    `json:"auth_kind"`
	ObservedAt   time.Time `json:"observed_at"`
	Completeness string    `json:"completeness"`
	SetsCookie   *bool     `json:"sets_cookie"` // nil for legacy observations
}

// ObservationKind describes the direction of a signal, not login state.
func ObservationKind(cookie, authorization, setsCookie bool) string {
	switch {
	case cookie && authorization:
		return "composite"
	case authorization:
		return "authorization"
	case cookie:
		return "cookie"
	case setsCookie:
		return "response_only"
	default:
		return ""
	}
}

func (d *DB) RecordAuthObservation(ctx context.Context, task int64, event uuid.UUID, at time.Time, cookie, authorization, setsCookie bool) error {
	kind := ObservationKind(cookie, authorization, setsCookie)
	if task <= 0 || event == uuid.Nil || kind == "" {
		return errors.New("invalid observation")
	}
	// Recheck consent at commit, including the beginning of the current window.
	// An event from a previous activation cannot slip through on re-enable.
	_, err := d.ExecContext(ctx, `INSERT INTO auth_observations(task_id,event_id,auth_kind,observed_at,sets_cookie)
 SELECT id,$2,$3,$4,$5 FROM tasks WHERE id=$1 AND auth_observe
 AND auth_observe_since <= $4::timestamptz AND $4 > clock_timestamp()-interval '24 hours' AND $4 <= clock_timestamp()
 AND status='running' AND NOT paused AND NOT queued AND archived_at IS NULL AND deleted_at IS NULL
 AND (deadline_at IS NULL OR deadline_at>clock_timestamp())
 FOR SHARE ON CONFLICT DO NOTHING`, task, event, kind, at, setsCookie)
	return err
}

func (d *DB) AuthObservations(ctx context.Context, task int64) ([]AuthObservation, error) {
	rows, err := d.QueryContext(ctx, `SELECT event_id::text,auth_kind,observed_at,sets_cookie FROM auth_observations o
 JOIN tasks t ON t.id=o.task_id WHERE task_id=$1
 AND t.auth_observe AND o.observed_at>=t.auth_observe_since
 AND o.observed_at>now()-interval '24 hours' AND o.observed_at<=now()
 AND t.archived_at IS NULL AND t.deleted_at IS NULL AND t.status NOT IN ('done','failed','timeout')
 ORDER BY observed_at DESC,event_id LIMIT 100`, task)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuthObservation{}
	for rows.Next() {
		o := AuthObservation{Completeness: "partial"}
		if err := rows.Scan(&o.EventID, &o.AuthKind, &o.ObservedAt, &o.SetsCookie); err != nil {
			return nil, err
		}
		if o.SetsCookie == nil && o.AuthKind != "authorization" {
			o.AuthKind = "legacy_unknown"
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
