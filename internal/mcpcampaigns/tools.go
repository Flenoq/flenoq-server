package mcpcampaigns

import (
	"context"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct {
	Variables      map[string]string `json:"variables,omitempty"`
	Variant        string            `json:"variant,omitempty"`
	ID             string            `json:"id,omitempty"`
	Cursor         string            `json:"cursor,omitempty"`
	Definition     map[string]any    `json:"definition,omitempty"`
	Winner         string            `json:"winner,omitempty"`
	To             string            `json:"to,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}
type Execute func(context.Context, string, Input) (any, error)

func add(s *mcp.Server, exec Execute, op string, write bool) {
	a := &mcp.ToolAnnotations{ReadOnlyHint: true}
	if write {
		yes := true
		a = &mcp.ToolAnnotations{DestructiveHint: &yes}
	}
	desc := "Campaign " + op + " in the authorized workspace."
	if write {
		desc += " Obtain explicit user approval before calling."
	}
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_campaign_" + op, Description: desc, Annotations: a}, func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
		out, e := exec(ctx, op, in)
		return nil, out, e
	})
}
func Register(s *mcp.Server, exec Execute, config, send bool) {
	for _, op := range []string{"list", "get", "report", "preview"} {
		add(s, exec, op, false)
	}
	if config {
		for _, op := range []string{"create", "update", "pause", "cancel", "finalize"} {
			add(s, exec, op, true)
		}
	}
	if config && send {
		for _, op := range []string{"schedule", "resume", "retry", "test"} {
			add(s, exec, op, true)
		}
	}
}
func Body(op string, in Input) any {
	switch op {
	case "create", "update", "preview":
		return in.Definition
	case "finalize":
		return map[string]string{"winner": in.Winner}
	case "test":
		return map[string]any{"to": in.To, "variables": in.Variables}
	}
	return nil
}
