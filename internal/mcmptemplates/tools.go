package mcmptemplates

import (
	"context"

	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct {
	Locale    string               `json:"locale,omitempty"`
	ID        string               `json:"id,omitempty"`
	Cursor    string               `json:"cursor,omitempty"`
	Template  client.TemplateInput `json:"template"`
	Variables map[string]string    `json:"variables,omitempty"`
}
type IDInput struct {
	Locale    string            `json:"locale,omitempty"`
	ID        string            `json:"id"`
	Variables map[string]string `json:"variables,omitempty"`
}
type ListInput struct {
	Cursor string `json:"cursor,omitempty"`
}
type Execute func(context.Context, string, Input) (any, error)

// Register adds template tools. The stdio server already registers read tools.
func Register(s *mcp.Server, execute Execute, readTools, allowWrite bool) {
	if readTools {
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_templates_list", Description: "List templates.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in ListInput) (*mcp.CallToolResult, any, error) {
				out, e := execute(ctx, "list", Input{Cursor: in.Cursor})
				return nil, out, e
			})
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_template_get", Description: "Read latest template source.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in IDInput) (*mcp.CallToolResult, any, error) {
				out, e := execute(ctx, "get", Input{ID: in.ID})
				return nil, out, e
			})
	}
	if !allowWrite {
		return
	}
	yes := true
	for _, op := range []string{"create", "update"} {
		op := op
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_template_" + op, Description: "Create a template version from MJML or HTML. Obtain user approval before changes.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
				out, e := execute(ctx, op, in)
				return nil, out, e
			})
	}
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_template_render", Description: "Preview the latest template with variables, without sending."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in IDInput) (*mcp.CallToolResult, any, error) {
			out, e := execute(ctx, "render", Input{ID: in.ID, Variables: in.Variables, Locale: in.Locale})
			return nil, out, e
		})
}
