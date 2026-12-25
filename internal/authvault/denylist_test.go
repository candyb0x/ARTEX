package authvault

import "testing"

func TestParseAndMatchDenylist(t *testing.T) {
	cases := []struct {
		raw       string
		exactHost bool
		wantKind  string
		wantNorm  string
		wantDisp  string
		match     [][2]string // {origin, host}
		noMatch   [][2]string
	}{
		{
			raw: "Example.COM.", exactHost: false,
			wantKind: DenyDomain, wantNorm: "example.com", wantDisp: "example.com",
			match:   [][2]string{{"https://example.com", "example.com"}, {"https://a.example.com", "a.example.com"}, {"http://a.b.example.com:8080", "a.b.example.com"}},
			noMatch: [][2]string{{"https://notexample.com", "notexample.com"}, {"https://example.org", "example.org"}},
		},
		{
			raw: "*.cdn.example.com", exactHost: false,
			wantKind: DenySubdomain, wantNorm: "cdn.example.com", wantDisp: "*.cdn.example.com",
			match:   [][2]string{{"https://img.cdn.example.com", "img.cdn.example.com"}, {"https://a.b.cdn.example.com", "a.b.cdn.example.com"}},
			noMatch: [][2]string{{"https://cdn.example.com", "cdn.example.com"}, {"https://example.com", "example.com"}},
		},
		{
			raw: ".sso.corp.local", exactHost: false,
			wantKind: DenySubdomain, wantNorm: "sso.corp.local", wantDisp: "*.sso.corp.local",
			match:   [][2]string{{"https://id.sso.corp.local", "id.sso.corp.local"}},
			noMatch: [][2]string{{"https://sso.corp.local", "sso.corp.local"}},
		},
		{
			raw: "login.example.com", exactHost: true,
			wantKind: DenyExactHost, wantNorm: "login.example.com", wantDisp: "login.example.com",
			match:   [][2]string{{"https://login.example.com", "login.example.com"}, {"http://login.example.com:8080", "login.example.com"}},
			noMatch: [][2]string{{"https://sub.login.example.com", "sub.login.example.com"}, {"https://example.com", "example.com"}},
		},
		{
			raw: "https://app.example.com:8443", exactHost: false,
			wantKind: DenyOrigin, wantNorm: "https://app.example.com:8443", wantDisp: "https://app.example.com:8443",
			match:   [][2]string{{"https://app.example.com:8443", "app.example.com"}},
			noMatch: [][2]string{{"https://app.example.com", "app.example.com"}, {"http://app.example.com:8443", "app.example.com"}},
		},
		{
			raw: "10.0.0.1/24", exactHost: false,
			wantKind: DenyCIDR, wantNorm: "10.0.0.0/24", wantDisp: "10.0.0.0/24",
			match:   [][2]string{{"http://10.0.0.42:8080", "10.0.0.42"}},
			noMatch: [][2]string{{"http://10.0.1.42:8080", "10.0.1.42"}, {"https://example.com", "example.com"}},
		},
		{
			raw: "127.0.0.1", exactHost: false,
			wantKind: DenyExactHost, wantNorm: "127.0.0.1", wantDisp: "127.0.0.1",
			match:   [][2]string{{"http://127.0.0.1:8080", "127.0.0.1"}},
			noMatch: [][2]string{{"http://127.0.0.2:8080", "127.0.0.2"}},
		},
	}

	for _, tc := range cases {
		kind, norm, disp, err := ParseDenylistPattern(tc.raw, tc.exactHost)
		if err != nil {
			t.Fatalf("ParseDenylistPattern(%q, %v): %v", tc.raw, tc.exactHost, err)
		}
		if kind != tc.wantKind || norm != tc.wantNorm || disp != tc.wantDisp {
			t.Fatalf("ParseDenylistPattern(%q, %v) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, tc.exactHost, kind, norm, disp, tc.wantKind, tc.wantNorm, tc.wantDisp)
		}
		rule := DenylistRule{Pattern: disp, MatchKind: kind, Normalized: norm}
		for _, m := range tc.match {
			if !DenylistMatches([]DenylistRule{rule}, m[0], m[1]) {
				t.Fatalf("rule %+v should match %v", rule, m)
			}
		}
		for _, nm := range tc.noMatch {
			if DenylistMatches([]DenylistRule{rule}, nm[0], nm[1]) {
				t.Fatalf("rule %+v should NOT match %v", rule, nm)
			}
		}
	}

	// Empty denylist matches nothing (default capture-all).
	if DenylistMatches(nil, "https://any.example.test", "any.example.test") {
		t.Fatal("empty denylist matched")
	}

	for _, bad := range []struct {
		raw   string
		exact bool
	}{
		{"", false},
		{"*", false},
		{"*.", false},
		{"a.*.example.com", false},
		{"*.127.0.0.1", false},
		{"https://example.com/path", false},
		{"https://example.com", true},
		{"*.example.com", true},
		{"10.0.0.0/8", true},
		{"10.0.0.0/99", false},
		{"example.com:8443", false},
		{"bad host", false},
	} {
		if _, _, _, err := ParseDenylistPattern(bad.raw, bad.exact); err == nil {
			t.Fatalf("expected error for invalid pattern (%q, exact=%v)", bad.raw, bad.exact)
		}
	}
}
