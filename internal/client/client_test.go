package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const tenant = "11111111-1111-1111-1111-111111111111"
const workspace = "22222222-2222-2222-2222-222222222222"
const message = "33333333-3333-3333-3333-333333333333"

func TestClientBoundaries(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing authorization")
		}
		if r.URL.Path != "/v1/tenants/"+tenant+"/workspaces/"+workspace+"/messages/"+message {
			t.Error("invalid path")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + message + `","status":"queued"}`))
	}))
	defer srv.Close()
	c, err := New(Config{URL: srv.URL, Tenant: tenant, Workspace: workspace, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.GetMessage(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if _, err = c.GetMessage(context.Background(), "../other"); err == nil {
		t.Fatal("path traversal accepted")
	}
	if calls != 1 {
		t.Fatal("unexpected request")
	}
	if _, err = New(Config{URL: "http://example.test"}); err == nil {
		t.Fatal("remote plaintext accepted")
	}
	if _, err = New(Config{URL: srv.URL, Tenant: "../x"}); err == nil {
		t.Fatal("invalid tenant accepted")
	}
}
func TestRedirectAndIdempotency(t *testing.T) {
	leaked := false
	sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer sink.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Idempotency-Key") != "stable" {
			t.Error("missing key")
		}
		http.Redirect(w, r, sink.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL, Tenant: tenant, Workspace: workspace, Token: "test-token"})
	_, err := c.Send(context.Background(), "stable", SendRequest{To: "test@example.test", Subject: "Hi", HTML: "Hi"})
	if err == nil || !strings.Contains(err.Error(), "307") || leaked {
		t.Fatal("redirect not blocked")
	}
	if _, err = c.Send(context.Background(), "", SendRequest{}); err == nil {
		t.Fatal("missing idempotency accepted")
	}
}
