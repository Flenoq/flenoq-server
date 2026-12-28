package mcpauth

import "testing"

func TestCLILoopbackRedirect(t *testing.T) {
	for _, tc := range []struct {
		uri  string
		want bool
	}{
		{"http://127.0.0.1:12345/callback", true},
		{"http://127.0.0.1:65535/callback", true},
		{"http://127.0.0.1/callback", false},
		{"http://localhost:12345/callback", false},
		{"http://127.0.0.1.evil.test:12345/callback", false},
		{"http://user@127.0.0.1:12345/callback", false},
		{"http://127.0.0.1:12345/other", false},
		{"http://127.0.0.1:12345/callback?next=evil", false},
		{"https://127.0.0.1:12345/callback", false},
	} {
		if got := validCLIRedirect(tc.uri); got != tc.want {
			t.Errorf("validCLIRedirect(%q) = %v, want %v", tc.uri, got, tc.want)
		}
	}
}
