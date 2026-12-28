package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestToolsAndScopes(t *testing.T) {
	sent := make(chan string, 1)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing credential")
		}
		if r.Method == "POST" {
			sent <- r.Header.Get("Idempotency-Key")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[],"next_cursor":""}`))
	}))
	defer api.Close()
	c, err := client.New(client.Config{URL: api.URL, Tenant: "11111111-1111-1111-1111-111111111111", Workspace: "22222222-2222-2222-2222-222222222222", Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, ct := mcp.NewInMemoryTransports()
		server, err := New(c, allow).Connect(ctx, st, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		tools, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := 32
		if allow {
			want = 33
		}
		if len(tools.Tools) != want {
			t.Fatalf("got %d tools, want %d", len(tools.Tools), want)
		}
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "flenoq_messages_list", Arguments: map[string]any{}})
		if err != nil || res.IsError {
			t.Fatalf("tool call failed: %v", err)
		}
		if allow {
			res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "flenoq_message_send", Arguments: map[string]any{
				"idempotency_key": "stable", "message": map[string]any{"to": "test@example.test", "subject": "Hello", "html": "Hi"},
			}})
			if err != nil || res.IsError {
				t.Fatalf("send failed: %v", err)
			}
			select {
			case key := <-sent:
				if key != "stable" {
					t.Fatal("missing idempotency key")
				}
			default:
				t.Fatal("no send")
			}
		}
		session.Close()
		server.Close()
		cancel()
	}
}

func TestProviderConfigOptIn(t *testing.T) {
	c, err := client.New(client.Config{URL: "http://127.0.0.1:12345"})
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, ct := mcp.NewInMemoryTransports()
		server, err := NewWithConfig(c, false, enabled).Connect(ctx, st, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		tools, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for _, tool := range tools.Tools {
			names[tool.Name] = true
		}
		if !names["flenoq_blocks_list"] || !names["flenoq_block_get"] || names["flenoq_block_put"] != enabled || !names["flenoq_email_providers_list"] || !names["flenoq_email_provider_get"] || names["flenoq_email_provider_add"] != enabled || names["flenoq_email_provider_delete"] != enabled {
			t.Fatal("incorrect provider tool exposure")
		}
		session.Close()
		server.Close()
		cancel()
	}
}

func TestWorkspaceToolUsesScopedAPI(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/tenants/11111111-1111-1111-1111-111111111111/workspaces/22222222-2222-2222-2222-222222222222/webhooks" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing auth")
		}
		if r.Method == "POST" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"test","secret":"once"}`))
			return
		}
		_, _ = w.Write([]byte("[]"))
	}))
	defer api.Close()
	c, e := client.New(client.Config{URL: api.URL, Tenant: "11111111-1111-1111-1111-111111111111", Workspace: "22222222-2222-2222-2222-222222222222", Token: "test-token"})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, ct := mcp.NewInMemoryTransports()
	server, e := NewWithConfig(c, false, true).Connect(ctx, st, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	session, e := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"flenoq_workspace_read", map[string]any{"operation": "webhooks.list"}},
		{"flenoq_workspace_write", map[string]any{"operation": "webhooks.create", "body": map[string]any{"url": "https://example.org", "kinds": []string{"message.accepted"}, "enabled": true}}},
	} {
		res, e := session.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
		if e != nil || res.IsError {
			t.Fatalf("%s: %+v %v", tc.name, res, e)
		}
	}
}
