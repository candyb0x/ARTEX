package authvault

import "time"

// Outcome is a result from the in-process test service for a specific grant.
// Passive traffic has no grant association and must never drive this state.
type Outcome struct {
	Status           int
	SignedOut        bool
	LoginRedirect    bool
	SessionCleared   bool
	IdentityMismatch bool
	AuthorityRevoked bool
}

type Decision struct {
	State  string
	Reason string
}

// Reassess is monotone for a running operation: no outcome creates a grant,
// extends its deadline or turns a stale identity back into a verified one.
func (e Entry) Reassess(now time.Time, o Outcome) Decision {
	keep := Decision{e.State, "NO_CHANGE"}
	if e.State != "verified" {
		return keep
	}
	switch {
	case e.LoginUntil != nil && !now.Before(*e.LoginUntil):
		return Decision{"expired", "LOGIN_EXPIRED"}
	case o.AuthorityRevoked || e.Proof.State == "revoked":
		return Decision{"revoked", "ISSUER_REVOKED"}
	case o.IdentityMismatch:
		return Decision{"invalid", "IDENTITY_MISMATCH"}
	case o.SessionCleared:
		return Decision{"invalid", "SESSION_CLEARED"}
	case !now.Before(e.Expires) || e.Proof.State == "expired" || e.Proof.State == "verified" && !now.Before(e.Proof.Until):
		return Decision{"expired", "LIFETIME_ENDED"}
	case !now.Before(e.RetainUntil):
		return Decision{"retention_ended", "RETENTION_ENDED"}
	case e.Proof.State == "invalid":
		return Decision{"invalid", "INVALID_EVIDENCE"}
	case !e.Present || !e.Proof.Active(now):
		return Decision{"stale", "EVIDENCE_UNAVAILABLE"}
	case !e.fresh(now):
		return Decision{"stale", "EVIDENCE_STALE"}
	case o.Status == 401:
		return Decision{"stale", "AUTHENTICATION_REQUIRED"}
	case o.Status == 200 && o.SignedOut:
		return Decision{"stale", "SIGNED_OUT"}
	case o.LoginRedirect && (o.Status == 301 || o.Status == 302 || o.Status == 303 || o.Status == 307 || o.Status == 308):
		return Decision{"stale", "LOGIN_REDIRECT"}
	default:
		// This includes permission denials, proxy failures, throttling and timeouts.
		return keep
	}
}

func (e Entry) fresh(now time.Time) bool {
	if e.Due == nil || e.VerifiedAt == nil || now.Before(*e.VerifiedAt) || !now.Before(*e.Due) {
		return false
	}
	if e.Live() {
		return true
	}
	return now.Before(e.VerifiedAt.Add(Freshness))
}
