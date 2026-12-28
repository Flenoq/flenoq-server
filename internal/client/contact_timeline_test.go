package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestContactTimelinePage(t *testing.T) {
	const id = "11111111-1111-4111-8111-111111111111"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cursor") != "opaque+/=" || r.URL.Query().Get("limit") != "12" || r.Header.Get("Authorization") != "Bearer test" {
			t.Error("missing timeline query or authorization")
		}
		w.Header().Set("X-Flenoq-Timeline-Next-Cursor", "next")
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()
	c, err := New(Config{URL: srv.URL, Tenant: id, Workspace: id, Token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	b, next, err := c.ContactTimelinePage(context.Background(), id, "opaque+/=", 12)
	if err != nil || string(b) != "[]" || next != "next" {
		t.Fatalf("unexpected page: %s %q %v", b, next, err)
	}
	if _, _, err = c.ContactTimelinePage(context.Background(), id, "", 201); err == nil {
		t.Fatal("accepted invalid limit")
	}
}
