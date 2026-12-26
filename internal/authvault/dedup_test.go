package authvault

import "testing"

func TestCookieNoiseAndVolatileClassification(t *testing.T) {
	noise := []string{
		"_ga", "_gid", "_gat", "_gcl_au", "_fbp", "_fbc", "_clck", "_clsk",
		"_ga_JJ8F9TCCXB", "_ga_H9L9M7D41X", "__utma", "__utmz", "install_utm",
		"utm_source", "campaign_utm", "_hjSessionUser_1", "_ym_uid", "_dd_s_v2",
		"_octo", "color_mode", "preferred_color_mode", "cpu_bucket", "ui_eligible",
		"logged_in", "dotcom_user", "has_recent_activity", "last_write_ms",
		"__Host-ghlw", "SEARCH_SAMESITE", "OTZ", "AEC", "SOCS",
		"csrf_token", "XSRF-TOKEN", "tz", "theme", "locale",
	}
	for _, name := range noise {
		if !IsNoiseCookie(name) {
			t.Errorf("expected noise cookie %q to be ignored", name)
		}
	}

	volatile := []string{
		"_gh_sess", "SIDCC", "__Secure-1PSIDCC", "__Secure-3PSIDCC",
		"__Secure-1PSIDTS", "__Secure-3PSIDTS", "__cf_bm", "cf_clearance",
		"AWSALB", "AWSALBCORS", "BIGipServerpool_web",
	}
	for _, name := range volatile {
		if IsNoiseCookie(name) {
			t.Errorf("volatile cookie %q should be kept in payload, not treated as noise", name)
		}
		if !IsVolatileCookie(name) {
			t.Errorf("expected %q to be classified as volatile", name)
		}
	}

	stableAuth := []string{
		"user_session", "__Host-user_session_same_site", "saved_user_sessions",
		"SID", "HSID", "SSID", "APISID", "SAPISID", "__Secure-1PSID", "__Secure-3PSID",
		"JSESSIONID", "PHPSESSID", "ASP.NET_SessionId", "session_id", "auth_token",
	}
	for _, name := range stableAuth {
		if IsNoiseCookie(name) {
			t.Errorf("real auth cookie %q must not be ignored as noise", name)
		}
		if IsVolatileCookie(name) {
			t.Errorf("real auth cookie %q must not be classified as volatile", name)
		}
	}
}

func TestAuthorizationCredentialSchemes(t *testing.T) {
	accepted := []struct {
		header     string
		wantScheme string
		wantBearer bool
	}{
		{"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.sig", "bearer", true},
		{"GitHub-Bearer ghu_testToken1234567890", "github-bearer", true},
		{"Token ghp_abcdefghijklmnop", "token", false},
		{"ApiKey sk-test-1234567890", "apikey", false},
		{"Basic dXNlcjpwYXNz", "basic", false},
		{"PAT pat_opaque_value_12345", "pat", false},
		{"Custom-Token opaquevalue12345", "custom-token", false},
	}
	for _, tc := range accepted {
		scheme, tok, ok := AuthorizationCredential(tc.header)
		if !ok || scheme != tc.wantScheme || tok == "" {
			t.Errorf("AuthorizationCredential(%q) = (%q, %q, %v), want scheme %q ok=true", tc.header, scheme, tok, ok, tc.wantScheme)
		}
		bt, bok := BearerToken(tc.header)
		if bok != tc.wantBearer || (tc.wantBearer && bt != tok) {
			t.Errorf("BearerToken(%q) = (%q, %v), want ok=%v", tc.header, bt, bok, tc.wantBearer)
		}
	}

	rejected := []string{
		"",
		"Bearer",
		`Digest username="alice", realm="api", nonce="abc"`,
		"AWS4-HMAC-SHA256 Credential=AKIA/20261226/us-east-1/s3/aws4_request",
		"SAPISIDHASH 1798300203_abcdef1234567890",
		"SAPISID1PHASH 1798300203_abcdef1234567890",
		"SAPISID3PHASH 1798300203_abcdef1234567890",
		"NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==",
		"Negotiate YIIFzgYGKwYBBQUCoIIFwjCCBb6g",
		"DPoP eyJhbGciOiJFUzI1NiJ9.eyJodG0iOiJHRVQifQ.sig",
		"CustomScheme k=v,a=b",
		"CustomScheme short",
	}
	for _, header := range rejected {
		if scheme, tok, ok := AuthorizationCredential(header); ok {
			t.Errorf("AuthorizationCredential(%q) unexpectedly accepted as (%q, %q)", header, scheme, tok)
		}
	}
}
