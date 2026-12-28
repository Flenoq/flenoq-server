package mcpdelivery

import (
	"context"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct {
	ID   string
	Body any
}
type Execute func(context.Context, string, Input) (any, error)
type empty struct{}
type settings struct {
	Opens  bool     `json:"track_opens"`
	Clicks bool     `json:"track_clicks"`
	Hosts  []string `json:"allowed_hosts"`
}
type domain struct {
	Domain string `json:"domain"`
}
type consent struct {
	ID      string `json:"contact_id"`
	Allowed bool   `json:"allowed"`
	Source  string `json:"source"`
}
type source struct {
	ID    string `json:"provider_id"`
	Topic string `json:"topic_arn"`
}
type id struct {
	ID string `json:"id"`
}

func add[T any](s *mcp.Server, name, op string, write bool, run Execute, convert func(T) Input) {
	a := &mcp.ToolAnnotations{ReadOnlyHint: true}
	if write {
		yes := true
		a = &mcp.ToolAnnotations{DestructiveHint: &yes}
	}
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_delivery_" + name, Description: "Manage delivery and privacy settings. Obtain user approval before mutations.", Annotations: a},
		func(ctx context.Context, _ *mcp.CallToolRequest, in T) (*mcp.CallToolResult, any, error) {
			out, e := run(ctx, op, convert(in))
			return nil, out, e
		})
}
func Register(s *mcp.Server, run Execute, write bool) {
	for _, op := range []string{"settings", "metrics", "domain"} {
		add(s, op, op, false, run, func(empty) Input { return Input{} })
	}
	add(s, "message", "message", false, run, func(x id) Input { return Input{ID: x.ID} })
	add(s, "get_ses", "get-ses", false, run, func(x id) Input { return Input{ID: x.ID} })
	if !write {
		return
	}
	add(s, "set_settings", "set-settings", true, run, func(x settings) Input {
		return Input{Body: map[string]any{"track_opens": x.Opens, "track_clicks": x.Clicks, "allowed_hosts": x.Hosts}}
	})
	add(s, "set_domain", "set-domain", true, run, func(x domain) Input { return Input{Body: map[string]any{"domain": x.Domain}} })
	for _, op := range []string{"verify-domain", "delete-domain"} {
		add(s, op, op, true, run, func(empty) Input { return Input{} })
	}
	add(s, "consent", "consent", true, run, func(x consent) Input {
		return Input{ID: x.ID, Body: map[string]any{"allowed": x.Allowed, "source": x.Source}}
	})
	add(s, "set_ses", "set-ses", true, run, func(x source) Input { return Input{ID: x.ID, Body: map[string]any{"topic_arn": x.Topic}} })
	add(s, "delete_ses", "delete-ses", true, run, func(x id) Input { return Input{ID: x.ID} })
}
