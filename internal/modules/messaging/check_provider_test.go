package messaging

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckProviderDraft(t *testing.T) {
	s := Service{}
	ctx := context.Background()
	if err := s.CheckProvider(ctx, nil, "ws", "", ProviderInput{Name: "Capture", SMTPConfig: SMTPConfig{Type: "test", From: "a@example.test", RatePerSecond: 10}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckProvider(ctx, nil, "ws", "", ProviderInput{Name: "SMTP", SMTPConfig: SMTPConfig{Type: "smtp", Host: "smtp://smtp.example.test", Port: 587, From: "a@example.test", TLS: "starttls", RatePerSecond: 10}}); !errors.Is(err, ErrProviderInvalid) {
		t.Fatalf("url host: %v", err)
	}
	if err := s.CheckProvider(ctx, nil, "ws", "", ProviderInput{Name: "SMTP", SMTPConfig: SMTPConfig{Type: "smtp", Host: "smtp.example.test", Port: 587, Username: "user", From: "a@example.test", TLS: "starttls", RatePerSecond: 10}}); !errors.Is(err, ErrProviderInvalid) {
		t.Fatalf("username without password: %v", err)
	}
	if err := s.CheckProvider(ctx, nil, "ws", "", ProviderInput{Name: "SMTP", Password: "secret", SMTPConfig: SMTPConfig{Type: "smtp", Host: "smtp.example.test", Port: 587, From: "a@example.test", TLS: "starttls", RatePerSecond: 10}}); !errors.Is(err, ErrProviderInvalid) {
		t.Fatalf("password without username: %v", err)
	}
	rec := httptest.NewRecorder()
	s.checkProvider(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"Capture","type":"test","from":"a@example.test","rate_per_second":10}`)), nil, "ws")
	if rec.Code != 204 {
		t.Fatalf("check handler: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.checkProvider(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"Capture","type":"test","from":"a@example.test","rate_per_second":10,"extra":true}`)), nil, "ws")
	if rec.Code != 400 {
		t.Fatalf("unknown field: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.checkProvider(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"SMTP","type":"smtp","host":"127.0.0.1","port":1,"from":"a@example.test","tls":"starttls","rate_per_second":10}`)), nil, "ws")
	if rec.Code != 502 || !strings.Contains(rec.Body.String(), `"code":"smtp_unreachable"`) || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("classified check: %d %s", rec.Code, rec.Body.String())
	}
}
