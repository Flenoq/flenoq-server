package messaging

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
)

func TestSenderDNSRecords(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	s := Sender{Domain: "example.com", Selector: "mail", Challenge: "flenoq=proof"}
	lookup := func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "_flenoq-sender.example.com":
			return []string{"flenoq=proof"}, nil
		case "example.com":
			return []string{"v=spf1 include:example.com -all"}, nil
		case "mail._domainkey.example.com":
			return []string{"v=DKIM1; k=ed25519; p=" + key}, nil
		case "_dmarc.example.com":
			return []string{"v=DMARC1; p=reject"}, nil
		}
		return nil, errors.New("not found")
	}
	d := inspectSenderDNS(context.Background(), s, lookup)
	if !d.ownership || !d.spf || !d.dkim || !d.dmarc {
		t.Fatalf("missing evidence %+v", d)
	}
	s.Challenge = "other"
	d = inspectSenderDNS(context.Background(), s, func(context.Context, string) ([]string, error) { return nil, errors.New("timeout") })
	if d.ownership || d.spf || d.dkim || d.dmarc {
		t.Fatalf("DNS failure should fail closed %+v", d)
	}
	if hasSPF([]string{"v=spf1 -all", "v=spf1 ~all"}) || hasDKIM([]string{"v=DKIM1; p=invalid"}) || hasDMARC([]string{"v=DMARC1; p=invalid"}) {
		t.Fatal("invalid records accepted")
	}
}
func TestSenderValidation(t *testing.T) {
	for _, raw := range []string{"a@localhost", "a@example.com\r\nBcc: other@example.com", "not-an-email"} {
		if _, _, ok := normalizeSender(raw); ok {
			t.Errorf("accepted %q", raw)
		}
	}
	if email, domain, ok := normalizeSender("Sender <A@EXAMPLE.COM>"); !ok || email != "a@example.com" || domain != "example.com" {
		t.Fatal("normalization")
	}
}
