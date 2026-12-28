package messaging

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

type nativeRoundTripper func(*http.Request) (*http.Response, error)

func (f nativeRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNativeProviderContracts(t *testing.T) {
	cases := []struct {
		kind, host, path, auth string
		config                 SMTPConfig
		response               string
	}{
		{"ses", "email.eu-west-1.amazonaws.com", "/v2/email/outbound-emails", "AWS4-HMAC-SHA256", SMTPConfig{Username: "ACCESS", Region: "eu-west-1"}, `{}`},
		{"mailgun", "api.mailgun.net", "/v3/mail.example.com/messages", "Basic ", SMTPConfig{Domain: "mail.example.com"}, `{}`},
		{"postmark", "api.postmarkapp.com", "/email", "", SMTPConfig{}, `{"ErrorCode":0}`},
		{"sendgrid", "api.sendgrid.com", "/v3/mail/send", "Bearer ", SMTPConfig{}, `{}`},
		{"sparkpost", "api.sparkpost.com", "/api/v1/transmissions", "secret", SMTPConfig{}, `{"results":{"total_accepted_recipients":3,"total_rejected_recipients":0}}`},
		{"mailjet", "api.mailjet.com", "/v3.1/send", "Basic ", SMTPConfig{Username: "public"}, `{"Messages":[{"Status":"success"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			c := tc.config
			c.Type = tc.kind
			c.From = "Sender <sender@example.com>"
			if !c.validProvider() {
				t.Fatal("valid config rejected")
			}
			client := &http.Client{Transport: nativeRoundTripper(func(r *http.Request) (*http.Response, error) {
				if r.URL.Scheme != "https" || r.URL.Host != tc.host || r.URL.Path != tc.path || r.Method != "POST" {
					t.Errorf("unexpected endpoint %s %s", r.Method, r.URL)
				}
				auth := r.Header.Get("Authorization")
				if tc.auth != "" && !strings.HasPrefix(auth, tc.auth) {
					t.Errorf("invalid auth scheme %q", auth)
				}
				if tc.kind == "postmark" && r.Header.Get("X-Postmark-Server-Token") != "secret" {
					t.Error("missing token")
				}
				if tc.kind == "mailgun" {
					_, p, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
					if e != nil {
						t.Fatal(e)
					}
					m := multipart.NewReader(r.Body, p["boundary"])
					found := map[string]bool{}
					for {
						p, e := m.NextPart()
						if e == io.EOF {
							break
						}
						if e != nil {
							t.Fatal(e)
						}
						found[p.FormName()] = true
					}
					for _, name := range []string{"from", "to", "cc", "bcc", "subject", "html", "text", "attachment"} {
						if !found[name] {
							t.Errorf("missing %s", name)
						}
					}
				} else {
					var payload map[string]any
					if json.NewDecoder(r.Body).Decode(&payload) != nil {
						t.Error("invalid JSON")
					}
					raw, _ := json.Marshal(payload)
					if !strings.Contains(string(raw), "example.com") {
						t.Error("missing addresses")
					}
					if tc.kind == "ses" && !strings.Contains(string(raw), "Raw") {
						t.Error("missing raw MIME")
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.response)), Header: make(http.Header)}, nil
			})}
			env := Envelope{CC: []string{"cc@example.com"}, BCC: []string{"bcc@example.com"}, ReplyTo: "reply@example.com", Attachments: []Attachment{{Name: "file.pdf", ContentType: "application/pdf", Data: []byte("pdf")}}}
			if got := deliverNative(context.Background(), c, "secret", "to@example.com", "Subject", "<p>Body</p>", "Body", "00000000-0000-0000-0000-000000000001", env, false, client); got != accepted {
				t.Errorf("got %v", got)
			}
			req, err := nativeRequest(context.Background(), c, "secret", "", "", "", "", "", Envelope{}, true)
			if err != nil || req.Method != "GET" {
				t.Fatalf("test request: %v", err)
			}
		})
	}
}

func TestNativeRejectsUnsafeConfigAndClassifies(t *testing.T) {
	for _, c := range []SMTPConfig{
		{Type: "mailgun", Domain: "evil.example/../../x", From: "a@example.com"},
		{Type: "ses", Region: "us-east-1.evil.example", Username: "x", From: "a@example.com"},
		{Type: "sendgrid", Host: "evil.example", From: "a@example.com"},
		{Type: "unknown", From: "a@example.com"},
		{Type: "test", From: "a@example.com", Host: "smtp.example.com"},
		{Type: "test", From: "a@example.com", Username: "u"},
	} {
		if c.validProvider() {
			t.Errorf("accepted %+v", c)
		}
	}
	if !(SMTPConfig{Type: "test", From: "a@example.com", RatePerSecond: 10}).validProvider() {
		t.Fatal("valid test provider rejected")
	}
	c := SMTPConfig{Type: "sendgrid", From: "a@example.com"}
	for _, tc := range []struct {
		status int
		want   outcome
	}{{202, accepted}, {429, transient}, {400, permanent}, {500, unknown}, {302, permanent}} {
		client := &http.Client{Transport: nativeRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader("secret")), Header: make(http.Header)}, nil
		})}
		if got := deliverNative(context.Background(), c, "secret", "b@example.com", "Hi", "hi", "hi", "", Envelope{}, false, client); got != tc.want {
			t.Errorf("status %d got %d", tc.status, got)
		}
	}
}
