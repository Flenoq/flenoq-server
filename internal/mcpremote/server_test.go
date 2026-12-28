package mcpremote

import (
	"context"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRemoteSendToolRequiresScope(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		p := mcpauth.Principal{Scopes: []string{"messages:read"}}
		if allowed {
			p.Scopes = append(p.Scopes, "messages:send")
		}
		st, ct := mcp.NewInMemoryTransports()
		server, err := (&Server{}).server(p).Connect(ctx, st, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
		if err != nil {
			server.Close()
			cancel()
			t.Fatal(err)
		}
		tools, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tool := range tools.Tools {
			if tool.Name == "flenoq_message_send" {
				found = true
			}
		}
		if found != allowed {
			t.Fatalf("send visible=%v allowed=%v", found, allowed)
		}
		session.Close()
		server.Close()
		cancel()
	}
}
