package mcpblocks

import (
	"context"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct {
	Key     string `json:"key"`
	Version int    `json:"version,omitempty"`
	MJML    string `json:"mjml,omitempty"`
}
type Execute func(context.Context, string, Input) (any, error)

func Register(s *mcp.Server, execute Execute, write bool) {
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_blocks_list", Description: "List reusable MJML blocks.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			out, e := execute(ctx, "list", Input{})
			return nil, out, e
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_block_get", Description: "Read a block version.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
			out, e := execute(ctx, "get", in)
			return nil, out, e
		})
	if write {
		yes := true
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_block_put", Description: "Save a new immutable MJML block version. Obtain user approval first.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
				out, e := execute(ctx, "put", in)
				return nil, out, e
			})
	}
}
