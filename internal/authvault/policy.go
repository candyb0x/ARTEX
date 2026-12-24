// Package authvault models the offline profile used to qualify lifecycle and
// authorization decisions. It only sees the issuer's verdict and deadline.
package authvault

import (
	"regexp"
	"time"
)

const (
	Origin       = "https://app.example.test"
	Actor        = "tester_a"
	Operation    = "read_profile"
	Tool         = "managed_read"
	Lifetime     = 8 * time.Hour
	Freshness    = 5 * time.Minute
	Margin       = 30 * time.Second
	Cooldown     = time.Minute
	HourlyBudget = 10
)

var validKey = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,63}$")

func ValidKey(s string) bool {
	return validKey.MatchString(s) && s != "none" && s != "anonymous" && s != "auto"
}

type Evidence struct {
	State string
	Until time.Time
}

func (e Evidence) Active(now time.Time) bool {
	return e.State == "verified" && now.Before(e.Until)
}

type Entry struct {
	ID          string     `json:"id"`
	Revision    int64      `json:"revision"`
	Version     int64      `json:"material_version"`
	Mode        string     `json:"custody_mode"`
	State       string     `json:"state"`
	CreatedAt   time.Time  `json:"created_at"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty"`
	Due         *time.Time `json:"verification_due_at,omitempty"`
	RetainUntil time.Time  `json:"retain_until"`
	Expires     time.Time  `json:"credential_expires_at"`
	// A separate upper bound on delegation. This never grants access.
	LoginUntil *time.Time `json:"login_until,omitempty"`
	LoginRef   string     `json:"-"`
	Origin     string     `json:"origin"`
	Actor      string     `json:"actor_ref"`
	CanBind    bool       `json:"can_bind"`
	Reason     string     `json:"reason"`
	Owner      int64      `json:"-"`
	Source     int64      `json:"-"`
	Present    bool       `json:"-"`
	Proof      Evidence   `json:"-"`
	Epoch      int64      `json:"-"`
	// Live credential metadata. Empty SourceKind (legacy rows and offline
	// fixtures) keeps the original synthetic behavior.
	SourceKind          string     `json:"source_kind,omitempty"`
	AuthKind            string     `json:"auth_kind,omitempty"`
	Host                string     `json:"host,omitempty"`
	SourceRef           string     `json:"source_ref,omitempty"`
	ExtractedAt         *time.Time `json:"extracted_at,omitempty"`
	LastSeenAt          *time.Time `json:"last_seen_at,omitempty"`
	ReuseReviewRequired bool       `json:"reuse_review_required,omitempty"`
	IdentityKey         string     `json:"-"`
	Fingerprint         string     `json:"-"`
	Label               string     `json:"label,omitempty"`
}

// Live reports whether this entry holds real extracted material rather than
// the offline synthetic fixture.
func (e Entry) Live() bool { return IsLiveSource(e.SourceKind) }

type Binding struct {
	Entry
	BindingID string    `json:"binding_id"`
	Key       string    `json:"session_key"`
	Until     time.Time `json:"binding_until"`
	Usable    bool      `json:"usable"`
	CanVerify bool      `json:"can_verify"`
	UseUntil  time.Time `json:"usable_until"`
	Grantor   int64     `json:"-"`
}
type Task struct {
	ID, Epoch               int64
	Running, Ended, Observe bool
	Deadline                *time.Time
}

// Project deadlines on every access even while the retention worker is down.
func (e *Entry) Project(t Task, now time.Time) {
	if !e.Live() {
		e.Actor = Actor
		e.Origin = Origin
	}
	e.CanBind = false
	switch e.State {
	case "pending", "verified", "stale", "suspended":
	default:
		e.Reason = "REVOKED"
		return
	}
	switch {
	case !now.Before(e.Expires) || (e.LoginUntil != nil && !now.Before(*e.LoginUntil)):
		e.State = "expired"
	case !now.Before(e.RetainUntil):
		e.State = "retention_ended"
	case e.State == "verified":
		e.State = e.Reassess(now, Outcome{}).State
	}
	switch {
	case e.State == "expired" || e.State == "retention_ended" || e.State == "suspended" || e.State == "invalid" || e.State == "revoked":
		e.Reason = "REVOKED"
	case !e.proofAvailable(now):
		e.Reason = "MATERIAL_UNAVAILABLE"
	case !now.Before(e.Proof.Until.Add(-Margin)):
		e.Reason = "BINDING_EXPIRED"
	case t.ID <= 0:
		e.Reason = "TASK_REQUIRED"
	case t.Ended || (t.Deadline != nil && !now.Before(*t.Deadline)):
		e.Reason = "TASK_INACTIVE"
	case e.Mode == "task_only" && e.Source != t.ID:
		e.Reason = "TASK_ONLY"
	case e.Mode != "task_only" && e.Mode != "reusable":
		e.Reason = "SCOPE_DENIED"
	case !now.Before(e.Expires.Add(-Margin)):
		e.Reason = "BINDING_EXPIRED"
	default:
		e.CanBind = true
		e.Reason = "OK"
	}
}

// proofAvailable reports whether the material needed to bind and verify this
// entry is still present. A live candidate or stale entry keeps its sealed
// material for operator re-verification; only a verified entry is usable.
func (e Entry) proofAvailable(now time.Time) bool {
	if !e.Present {
		return false
	}
	if !e.Live() {
		return e.Proof.Active(now)
	}
	switch e.State {
	case "pending", "stale":
		return true
	case "verified":
		return e.Proof.Active(now)
	}
	return false
}

func Earliest(t time.Time, more ...time.Time) time.Time {
	for _, v := range more {
		if v.Before(t) {
			t = v
		}
	}
	return t
}

func (b *Binding) Decide(t Task, now time.Time, grantValid bool) {
	b.Project(t, now)
	b.CanBind = false
	b.Usable = false
	b.UseUntil = time.Time{}
	switch {
	case b.Reason != "OK":
		return
	case !grantValid:
		b.Reason = "REVOKED"
	case !t.Running:
		b.Reason = "TASK_INACTIVE"
	case !ValidKey(b.Key) || b.BindingID == "":
		b.Reason = "BINDING_REQUIRED"
	case !now.Before(b.Until):
		b.Reason = "BINDING_EXPIRED"
	case b.State != "verified" || b.Due == nil:
		b.Reason = "VERIFICATION_REQUIRED"
	default:
		until := Earliest(b.RetainUntil, b.Expires.Add(-Margin), b.Proof.Until.Add(-Margin), *b.Due, b.Until)
		if !b.Live() {
			until = Earliest(until, b.VerifiedAt.Add(Freshness))
		}
		b.UseUntil = until
		if t.Deadline != nil {
			b.UseUntil = Earliest(b.UseUntil, *t.Deadline)
		}
		if b.LoginUntil != nil {
			b.UseUntil = Earliest(b.UseUntil, *b.LoginUntil)
		}
		b.Usable = now.Before(b.UseUntil)
		if !b.Usable {
			b.Reason = "BINDING_EXPIRED"
		}
	}
}
