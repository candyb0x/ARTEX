package authvault

import (
	"testing"
	"time"
)

func TestPolicyWindows(t *testing.T) {
	now := time.Unix(123456, 0).UTC()
	next := now.Add(Freshness)
	good := Binding{Entry: Entry{Source: 1, Mode: "reusable", State: "verified", Present: true, Expires: now.Add(time.Hour), RetainUntil: now.Add(time.Hour), VerifiedAt: &now, Due: &next}, BindingID: "b", Key: "qa_reader", Until: now.Add(10 * time.Minute)}
	good.Proof = Evidence{State: "verified", Until: now.Add(time.Hour)}
	task := Task{ID: 2, Running: true}
	for _, tc := range []struct {
		name   string
		change func(*Binding)
		at     time.Time
		want   string
	}{
		{"valid", func(b *Binding) {}, now, "OK"},
		{"cutoff", func(b *Binding) { b.Expires = now.Add(Margin) }, now, "BINDING_EXPIRED"},
		{"other task", func(b *Binding) { b.Mode = "task_only" }, now, "TASK_ONLY"},
		{"missing", func(b *Binding) { b.Present = false }, now, "MATERIAL_UNAVAILABLE"},
		{"no issuer evidence", func(b *Binding) { b.Proof = Evidence{} }, now, "MATERIAL_UNAVAILABLE"},
		{"earlier session expiry", func(b *Binding) { b.Proof.Until = now.Add(Margin) }, now, "BINDING_EXPIRED"},
		{"stale", func(b *Binding) {}, next, "VERIFICATION_REQUIRED"},
		{"grant", func(b *Binding) { b.Until = now }, now, "BINDING_EXPIRED"},
		{"suspended", func(b *Binding) { b.State = "suspended" }, now, "REVOKED"},
		{"not yet valid", func(b *Binding) {}, now.Add(-time.Second), "VERIFICATION_REQUIRED"},
		{"unknown", func(b *Binding) { b.Expires = time.Time{} }, now, "REVOKED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := good
			tc.change(&b)
			b.Decide(task, tc.at, true)
			if b.Reason != tc.want || b.Usable != (tc.want == "OK") {
				t.Fatalf("%+v", b)
			}
		})
	}
	good.Decide(task, now, false)
	if good.Usable {
		t.Fatal("missing approval")
	}
	for _, s := range []string{"", "none", "auto", "anonymous", "a/b", "a\n", "A"} {
		if ValidKey(s) {
			t.Fatal(s)
		}
	}
}
