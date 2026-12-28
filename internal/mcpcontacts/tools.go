package mcpcontacts

import (
	"context"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct {
	ID        string `json:"id,omitempty"`
	List      string `json:"list_id,omitempty"`
	Cursor    string `json:"cursor,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Search    string `json:"search,omitempty"`
	Email     string `json:"email,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
	Name      string `json:"name,omitempty"`
	Public    bool   `json:"public,omitempty"`
	Status    string `json:"status,omitempty"`
	Source    string `json:"source,omitempty"`
}
type Execute func(context.Context, string, Input) (any, error)

func Register(s *mcp.Server, execute Execute, write bool) {
	ops := []string{"list", "get", "lists", "subscriptions", "timeline"}
	if write {
		ops = append(ops, "upsert", "save-list", "subscribe")
	}
	for _, op := range ops {
		op := op
		annotations := &mcp.ToolAnnotations{ReadOnlyHint: true}
		description := "Read contact data in the authorized workspace."
		if op == "upsert" || op == "save-list" || op == "subscribe" {
			yes := true
			annotations = &mcp.ToolAnnotations{DestructiveHint: &yes}
			description = "Modify contacts or subscriptions. Obtain explicit user approval; subscriptions require evidence of consent."
		}
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_contacts_" + op, Description: description, Annotations: annotations},
			func(ctx context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
				out, e := execute(ctx, op, in)
				return nil, out, e
			})
	}
}
func Body(op string, in Input) any {
	switch op {
	case "upsert":
		return map[string]any{"email": in.Email, "profile": map[string]string{"first_name": in.FirstName, "last_name": in.LastName}}
	case "save-list":
		return map[string]any{"name": in.Name, "public": in.Public}
	case "subscribe":
		return map[string]string{"status": in.Status, "source": in.Source}
	}
	return nil
}
