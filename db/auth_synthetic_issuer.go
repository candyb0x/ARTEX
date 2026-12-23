package db

// This file implements only the local issuer's own synthetic identities.
// No HTTP, captured headers, user-supplied keys, URLs or agent input. Keys
// are random per fixture and confined to its authenticated storage envelope.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	av "github.com/Autumn-27/artex/internal/authvault"
	"github.com/golang-jwt/jwt/v5"
)

const (
	fixtureIssuer   = "unit.invalid"
	fixtureSubject  = "fictional"
	fixtureAudience = "local-test"
)

type syntheticEnvelope struct {
	Binding   string
	Cookie    fixtureCookie
	Key       []byte
	Assertion string
}

// The offline issuer has exactly one HTTPS origin, path and session slot.
// This data type is never populated from an observed or submitted HTTP header.
type fixtureCookie struct {
	Name, Value, Origin, Path string
	Secure                    bool
	Expires                   time.Time
	Removed                   bool
}

func (c fixtureCookie) eligible(now time.Time) string {
	if c.Name != "sid" || c.Value == "" || c.Removed || !c.Secure ||
		c.Origin != av.Origin || c.Path != "/" {
		return "invalid"
	}
	if c.Expires.IsZero() {
		return "unknown"
	}
	if !now.Before(c.Expires) {
		return "expired"
	}
	return "verified"
}

// Kept separately from the encrypted marker. The issuer can end or shorten
// the life of a session without reissuing the assertion.
type issuerSession struct {
	digest        []byte
	authenticated bool
	expires       time.Time
	revoked       bool
}

// Pin the per-registration key along with the session in the issuer's
// own record. A different key plus an assertion it signs is not sufficient.
func fixtureDigest(session string, key []byte) []byte {
	h := sha256.New()
	h.Write([]byte("artex-offline-session-v2\x00"))
	h.Write(key) // always 32 bytes
	h.Write([]byte(session))
	return h.Sum(nil)
}

func newSyntheticEvidence(e av.Entry, versionID string, now time.Time) (string, []byte, error) {
	box := activeSecretBox.Load()
	if box == nil {
		return "", nil, errNoSecretKey
	}
	p := syntheticEnvelope{
		Binding: vaultMarker(e), Key: make([]byte, 32),
		Cookie: fixtureCookie{Name: "sid", Value: rand.Text(), Origin: av.Origin, Path: "/", Secure: true, Expires: e.Expires},
	}
	if _, err := rand.Read(p.Key); err != nil {
		return "", nil, err
	}
	claims := jwt.RegisteredClaims{Issuer: fixtureIssuer, Subject: fixtureSubject, Audience: jwt.ClaimStrings{fixtureAudience},
		NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(e.Expires)}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(p.Key)
	if err != nil {
		return "", nil, err
	}
	p.Assertion = signed
	encoded, err := json.Marshal(p)
	if err != nil {
		return "", nil, err
	}
	sealed, err := box.sealMarker(vaultMarkerRow{versionID, e.ID, e.Version}, string(encoded))
	return sealed, fixtureDigest(p.Cookie.Value, p.Key), err
}

func (p syntheticEnvelope) assertionProof(now time.Time) av.Evidence {
	if len(p.Key) != 32 || p.Assertion == "" {
		return av.Evidence{State: "invalid"}
	}
	var claims jwt.RegisteredClaims
	token, err := jwt.ParseWithClaims(p.Assertion, &claims, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 || t.Header["typ"] != "JWT" {
			return nil, errors.New("wrong fixture type")
		}
		return p.Key, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithIssuer(fixtureIssuer), jwt.WithSubject(fixtureSubject), jwt.WithAudience(fixtureAudience), jwt.WithExpirationRequired())
	if err != nil || token == nil || !token.Valid || claims.ExpiresAt == nil || len(claims.Audience) != 1 {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return av.Evidence{State: "expired"}
		}
		if errors.Is(err, jwt.ErrTokenNotValidYet) {
			return av.Evidence{State: "pending"}
		}
		return av.Evidence{State: "invalid"}
	}
	return av.Evidence{State: "verified", Until: claims.ExpiresAt.Time}
}

func (s issuerSession) sessionProof(p syntheticEnvelope, now time.Time) av.Evidence {
	if state := p.Cookie.eligible(now); state != "verified" {
		return av.Evidence{State: state}
	}
	if len(s.digest) != sha256.Size || s.expires.IsZero() {
		return av.Evidence{State: "unknown"}
	}
	if len(p.Key) != 32 || subtle.ConstantTimeCompare(s.digest, fixtureDigest(p.Cookie.Value, p.Key)) != 1 {
		return av.Evidence{State: "invalid"}
	}
	if s.revoked {
		return av.Evidence{State: "revoked"}
	}
	if !s.authenticated {
		return av.Evidence{State: "invalid"}
	}
	if !now.Before(s.expires) {
		return av.Evidence{State: "expired"}
	}
	return av.Evidence{State: "verified", Until: av.Earliest(s.expires, p.Cookie.Expires)}
}

func inspectSynthetic(e *av.Entry, versionID, marker string, session issuerSession, now time.Time) {
	e.Present = false
	e.Proof = av.Evidence{State: "unknown"}
	box := activeSecretBox.Load()
	if box == nil || marker == "" {
		return
	}
	plain, err := box.openMarker(vaultMarkerRow{versionID, e.ID, e.Version}, marker)
	if err != nil {
		return
	}
	var p syntheticEnvelope
	if json.Unmarshal([]byte(plain), &p) != nil || p.Binding != vaultMarker(*e) {
		return
	}
	e.Present = true
	e.Proof = session.sessionProof(p, now)
	if !e.Proof.Active(now) {
		return
	}
	assertion := p.assertionProof(now)
	if !assertion.Active(now) {
		e.Proof = assertion
		return
	}
	e.Proof.Until = av.Earliest(e.Proof.Until, assertion.Until, e.Expires)
}
