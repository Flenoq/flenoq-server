package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSegmentToolsOptInAndForwarding(t *testing.T) {
	var path, method string
	var body map[string]any
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, method = r.URL.RequestURI(), r.Method
		if r.Method == "POST" {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":3}`))
	}))
	defer api.Close()
	c, err := client.New(client.Config{URL: api.URL, Tenant: "11111111-1111-1111-1111-111111111111", Workspace: "22222222-2222-2222-2222-222222222222", Token: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		st, ct := mcp.NewInMemoryTransports()
		srv, err := NewWithConfig(c, false, enabled).Connect(ctx, st, nil)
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
		if !names["flenoq_segment_preview"] || !names["flenoq_contact_events"] || names["flenoq_event_create"] != enabled || names["flenoq_segment_delete"] != enabled {
			t.Fatal("incorrect tool exposure")
		}
		res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "flenoq_segment_preview", Arguments: map[string]any{"rules": map[string]any{"op": "and", "rules": []any{map[string]any{"field": "email", "op": "contains", "value": "example"}}}}})
		if err != nil || res.IsError || method != "POST" || !strings.HasSuffix(path, "/segments/preview") || body["rules"] == nil {
			t.Fatalf("preview failed: %v %s %s", err, method, path)
		}
		session.Close()
		srv.Close()
		cancel()
	}
}
