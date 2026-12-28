package contacts

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestTurnstileVerification(t *testing.T) {
	for _, tc := range []struct {
		body, action, host string
		ok, fail           bool
	}{
		{`{"success":true,"hostname":"example.test","action":"flenooq_subscribe"}`, "flenooq_subscribe", "example.test", true, false},
		{`{"success":true,"hostname":"evil.test","action":"flenooq_subscribe"}`, "flenooq_subscribe", "example.test", false, false},
		{`{"success":true,"hostname":"example.test","action":"other"}`, "flenooq_subscribe", "example.test", false, false},
		{`{"success":false}`, "flenooq_subscribe", "example.test", false, false},
		{`invalid`, "flenooq_subscribe", "example.test", false, true},
	} {
		c := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != "https://challenges.cloudflare.com/turnstile/v0/siteverify" || r.Method != "POST" {
				t.Fatal("unexpected target")
			}
			if e := r.ParseForm(); e != nil || r.Form.Get("secret") != "private" || r.Form.Get("response") != "token" {
				t.Fatal("invalid form")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
		})}
		ok, e := verifySiteverify(context.Background(), c, "private", "token", tc.host, tc.action)
		if ok != tc.ok || (e != nil) != tc.fail {
			t.Fatal(tc, ok, e)
		}
	}
}
func TestTurnstileHost(t *testing.T) {
	for _, h := range []string{"example.com", "sub.example.com", "localhost"} {
		if !validTurnstileHost(h) {
			t.Fatal(h)
		}
	}
	for _, h := range []string{"https://example.com", "*.example.com", "EXAMPLE.com", "example.com:443", "127.0.0.1/", "-x.example.com"} {
		if validTurnstileHost(h) {
			t.Fatal(h)
		}
	}
}
