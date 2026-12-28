package mcpproviders

import (
	"context"

	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Operation deliberately excludes credentials. Passwords must be provisioned
// through the platform or CLI's protected input, never through an AI tool.
type Input struct {
	ID     string                `json:"id,omitempty"`
	Name   string                `json:"name,omitempty"`
	Config client.ProviderConfig `json:"config"`
}
type IDInput struct {
	ID string `json:"id"`
}
type Empty struct{}
type Execute func(context.Context, string, Input) (any, error)

func Register(s *mcp.Server, execute Execute, allowConfig bool) {
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_email_providers_list", Description: "List email providers without credentials.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ Empty) (*mcp.CallToolResult, any, error) {
			out, err := execute(ctx, "list", Input{})
			return nil, out, err
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_email_provider_get", Description: "Read provider configuration without credentials.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in IDInput) (*mcp.CallToolResult, any, error) {
			out, err := execute(ctx, "get", Input{ID: in.ID})
			return nil, out, err
		})
	if !allowConfig {
		return
	}
	yes := true
	for _, op := range []string{"add", "update", "delete", "test", "set_default"} {
		op := op
		tool := &mcp.Tool{Name: "flenoq_email_provider_" + op, Description: "Manage an email provider (" + op + "). Obtain user approval before changes. Credentials cannot be supplied through MCP.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes}}
		if op == "add" || op == "update" {
			mcp.AddTool(s, tool, func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
				out, err := execute(ctx, op, in)
				return nil, out, err
			})
		} else {
			mcp.AddTool(s, tool, func(ctx context.Context, _ *mcp.CallToolRequest, in IDInput) (*mcp.CallToolResult, any, error) {
				out, err := execute(ctx, op, Input{ID: in.ID})
				return nil, out, err
			})
		}
	}
}
