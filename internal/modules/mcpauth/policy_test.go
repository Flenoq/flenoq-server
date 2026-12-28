package mcpauth

import "testing"

func TestRedirectPolicy(t *testing.T) {
	s := Service{HostedRedirects: []string{"https://client.example/callback"}}
	for _, u := range []string{"http://127.0.0.1:1234/callback", "http://[::1]:1234/cb", "http://localhost:1234/cb", "https://client.example/callback"} {
		if !s.validRedirect(u) {
			t.Errorf("rejected %s", u)
		}
	}
	for _, u := range []string{"http://evil.example/cb", "https://evil.example/cb", "http://127.0.0.1.evil/cb", "http://user@localhost/cb", "http://localhost/cb#fragment", "https://client.example/callback?x=1"} {
		if s.validRedirect(u) {
			t.Errorf("accepted %s", u)
		}
	}
}
func TestScopes(t *testing.T) {
	for _, raw := range []string{"", "messages:read messages:read", "test:read unknown"} {
		if _, ok := scopes(raw); ok {
			t.Errorf("accepted %q", raw)
		}
	}
	out, ok := scopes("test:read messages:read")
	if !ok || len(out) != 2 || out[0] != "messages:read" {
		t.Fatal(out, ok)
	}
}
