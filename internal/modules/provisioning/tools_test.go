package provisioning

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/Flenoq/flenoq-server/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Exercise the actual API through the shared CLI and stdio MCP client paths.
func exerciseTools(t *testing.T, mux *http.ServeMux, tenant, workspace, key, message, templateKey, templateID string) {
	t.Helper()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if bin := os.Getenv("FLENOQ_CLI_BIN"); bin != "" {
		cli := exec.CommandContext(ctx, bin, "messages", "get", message)
		cli.Env = append(os.Environ(), "FLENOQ_API_URL="+srv.URL, "FLENOQ_TENANT_ID="+tenant, "FLENOQ_WORKSPACE_ID="+workspace, "FLENOQ_API_KEY="+key, "FLENOQ_CA_FILE=")
		output, err := cli.Output()
		var got map[string]string
		if err != nil || json.Unmarshal(output, &got) != nil || got["id"] != message {
			t.Fatal("standalone CLI failed")
		}
	}
	api, err := client.New(client.Config{URL: srv.URL, Tenant: tenant, Workspace: workspace, Token: key})
	if err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	server, err := mcpserver.New(api, false).Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "integration", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"flenoq_messages_list", map[string]any{}},
		{"flenoq_message_get", map[string]any{"id": message}},
		{"flenoq_test_mode", map[string]any{}},
	} {
		result, e := session.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
		if e != nil || result == nil || result.IsError {
			t.Fatalf("MCP tool %s failed against real API", tc.name)
		}
	}
	templates, err := client.New(client.Config{URL: srv.URL, Tenant: tenant, Workspace: workspace, Token: templateKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = api.ListTemplates(ctx, ""); err == nil {
		t.Fatal("message key can read templates")
	}
	if _, err = templates.ListTemplates(ctx, ""); err != nil {
		t.Fatal("template list failed")
	}
	if _, err = templates.GetTemplate(ctx, templateID); err != nil {
		t.Fatal("template read failed")
	}
	if bin := os.Getenv("FLENOQ_CLI_BIN"); bin != "" {
		cli := exec.CommandContext(ctx, bin, "templates", "get", templateID)
		cli.Env = append(os.Environ(), "FLENOQ_API_URL="+srv.URL, "FLENOQ_TENANT_ID="+tenant, "FLENOQ_WORKSPACE_ID="+workspace, "FLENOQ_API_KEY="+templateKey, "FLENOQ_CA_FILE=")
		output, err := cli.Output()
		var result struct {
			ID string `json:"id"`
		}
		if err != nil || json.Unmarshal(output, &result) != nil || result.ID != templateID {
			t.Fatal("standalone CLI template read failed")
		}
	}
}
