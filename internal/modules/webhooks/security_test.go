package webhooks

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestURLSecurity(t *testing.T) {
	for _, raw := range []string{"http://example.org", "https://127.0.0.1", "https://169.254.169.254", "https://[::1]", "https://user@example.org", "https://example.org:8443", "https://example.org/?token=x", "https://10.1.1.1"} {
		if _, e := parseURL(raw); e == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, e := parseURL("https://example.org/events"); e != nil {
		t.Fatal(e)
	}
	if _, _, e := clientFor(context.Background(), "https://localhost"); e == nil {
		t.Fatal("localhost DNS allowed")
	}
	for _, ip := range []string{"::ffff:127.0.0.1", "100.64.0.1", "2001:db8::1", "64:ff9b::a00:1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Errorf("accepted %s", ip)
		}
	}
}
func TestSignatureAndKinds(t *testing.T) {
	a := signature([]byte("secret"), 123, []byte("body"))
	if !strings.HasPrefix(a, "t=123,v1=") || a == signature([]byte("secret"), 123, []byte("other")) || a == signature([]byte("secret"), 124, []byte("body")) {
		t.Fatal("signature not bound to payload and timestamp")
	}
	if valid(Input{URL: "https://example.org", Kinds: []string{"message.queued", "message.queued"}}) {
		t.Fatal("duplicate kinds")
	}
}
