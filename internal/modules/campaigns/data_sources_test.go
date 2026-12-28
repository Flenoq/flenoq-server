package campaigns

import (
	"context"
	"net/netip"
	"testing"
)

func TestSourceURLAndAddresses(t *testing.T) {
	for _, raw := range []string{"http://example.com", "https://127.0.0.1/x", "https://localhost/x", "https://example.com:8443/x", "https://user:pass@example.com", "https://example.com/?token=x", "https://example.internal"} {
		if _, ok := sourceURL(raw); ok {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, ok := sourceURL("https://example.com/data"); !ok {
		t.Fatal("valid URL rejected")
	}
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "::1", "fc00::1", "::ffff:127.0.0.1", "192.0.2.1"} {
		if sourcePublicIP(netip.MustParseAddr(ip)) {
			t.Errorf("accepted %s", ip)
		}
	}
	if publicSourceIPs([]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("127.0.0.1")}) {
		t.Fatal("mixed DNS accepted")
	}
	if _, err := fetchSource(context.Background(), "https://localhost/x", "secret"); err == nil {
		t.Fatal("localhost accepted")
	}
}
func TestSourceValueValidation(t *testing.T) {
	for _, raw := range []string{`null`, `{"invalid":{"name":"x"}}`, `{"00000000-0000-0000-0000-000000000001":{"bad-name":"x"}}`, `{"00000000-0000-0000-0000-000000000001":{"name":123}}`} {
		if _, err := parseSourceValues([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, err := parseSourceValues([]byte(`{"00000000-0000-0000-0000-000000000001":{"name":"Ada"}}`)); err != nil {
		t.Fatal(err)
	}
}
