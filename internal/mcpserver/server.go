package mcpserver

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/Flenoq/flenoq-server/internal/mcmptemplates"
	"github.com/Flenoq/flenoq-server/internal/mcpblocks"
	"github.com/Flenoq/flenoq-server/internal/mcpcampaigns"
	"github.com/Flenoq/flenoq-server/internal/mcpcontacts"
	"github.com/Flenoq/flenoq-server/internal/mcpdelivery"
	"github.com/Flenoq/flenoq-server/internal/mcpproviders"
	"github.com/Flenoq/flenoq-server/internal/mcpsegments"
	"github.com/Flenoq/flenoq-server/internal/mcpworkspace"
	"github.com/Flenoq/flenoq-server/internal/workspaceops"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type empty struct{}
type listInput struct {
	Status       string `json:"status,omitempty" jsonschema:"Optional message status filter"`
	Cursor       string `json:"cursor,omitempty" jsonschema:"Pagination cursor from a previous response"`
	Notification string `json:"notification,omitempty" jsonschema:"Optional transactional notification key"`
	Origin       string `json:"origin,omitempty" jsonschema:"Optional origin filter: transactional or other"`
}
type templateListInput struct {
	Cursor string `json:"cursor,omitempty" jsonschema:"Pagination cursor from a previous response"`
}
type templateInput struct {
	ID string `json:"id" jsonschema:"Template UUID"`
}
type getInput struct {
	ID string `json:"id" jsonschema:"Message UUID"`
}
type sendInput struct {
	IdempotencyKey string             `json:"idempotency_key" jsonschema:"Stable key; reuse for retries of the same message"`
	Message        client.SendRequest `json:"message"`
}

// New exposes only the workspace configured in the client's credentials.
// Sending is opt-in; no tool accepts credentials or workspace overrides.
func New(c *client.Client, allowSend bool) *mcp.Server {
	return NewWithConfig(c, allowSend, false)
}

func NewWithConfig(c *client.Client, allowSend, allowConfig bool) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "flenoq", Version: "0.1.0"}, nil)
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_status", Description: "Check API liveness and readiness.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			b, e := c.Status(ctx)
			return result(b, e)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_test_mode", Description: "Read the configured workspace test-mode setting.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			b, e := c.TestMode(ctx)
			return result(b, e)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_messages_list", Description: "List message metadata in the configured workspace.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in listInput) (*mcp.CallToolResult, any, error) {
			b, e := c.ListMessagesFiltered(ctx, in.Cursor, in.Status, in.Notification, in.Origin)
			return result(b, e)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_message_get", Description: "Get the status of a message in the configured workspace.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in getInput) (*mcp.CallToolResult, any, error) {
			b, e := c.GetMessage(ctx, in.ID)
			return result(b, e)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_templates_list", Description: "List template metadata in the configured workspace.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in templateListInput) (*mcp.CallToolResult, any, error) {
			b, e := c.ListTemplates(ctx, in.Cursor)
			return result(b, e)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_template_get", Description: "Read the latest template version in the configured workspace.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in templateInput) (*mcp.CallToolResult, any, error) {
			b, e := c.GetTemplate(ctx, in.ID)
			return result(b, e)
		})
	if allowSend {
		yes := true
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_message_send", Description: "Queue a message for delivery. Requires a stable idempotency key; obtain user approval before sending.",
			Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes, IdempotentHint: true}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in sendInput) (*mcp.CallToolResult, any, error) {
				b, e := c.Send(ctx, in.IdempotencyKey, in.Message)
				return result(b, e)
			})
	}
	mcpworkspace.Register(s, func(ctx context.Context, in workspaceops.Input, write bool) (any, error) {
		raw, e := c.WorkspaceOperation(ctx, in, write)
		if e != nil {
			return nil, errors.New("workspace operation failed")
		}
		var out any
		if e = json.Unmarshal(raw, &out); e != nil {
			return nil, e
		}
		return out, nil
	}, allowConfig)
	mcpblocks.Register(s, func(ctx context.Context, op string, in mcpblocks.Input) (any, error) {
		if op != "list" && in.Key == "" {
			return nil, errors.New("block key required")
		}
		var body *client.BlockInput
		if op == "put" {
			body = &client.BlockInput{MJML: in.MJML}
		}
		b, e := c.Blocks(ctx, in.Key, in.Version, body)
		if e != nil {
			return nil, errors.New("block operation failed")
		}
		var out any
		e = json.Unmarshal(b, &out)
		return out, e
	}, allowConfig)
	registerNotifications(s, c, allowConfig)
	mcpdelivery.Register(s, func(ctx context.Context, op string, in mcpdelivery.Input) (any, error) {
		b, e := c.DeliveryOperation(ctx, op, in.ID, in.Body)
		if e != nil {
			return nil, errors.New("delivery operation failed")
		}
		if len(b) == 0 {
			return map[string]bool{"ok": true}, nil
		}
		var out any
		e = json.Unmarshal(b, &out)
		return out, e
	}, allowConfig)
	mcpcampaigns.Register(s, func(ctx context.Context, op string, in mcpcampaigns.Input) (any, error) {
		cursor := in.Cursor
		if op == "report" {
			cursor = in.Variant
		}
		b, e := c.CampaignOperation(ctx, op, in.ID, cursor, in.IdempotencyKey, mcpcampaigns.Body(op, in))
		if e != nil {
			return nil, e
		}
		return b, nil
	}, allowConfig, allowSend)
	mcpsegments.Register(s, func(ctx context.Context, op string, in mcpsegments.Input) (any, error) {
		route := op
		if op == "segment-members" && in.EligibleOnly {
			route = "segment-eligible-members"
		}
		b, e := c.SegmentOperation(ctx, route, in.ID, in.Cursor, mcpsegments.Body(op, in))
		if e != nil {
			return nil, errors.New("event or segment operation failed")
		}
		var out any
		e = json.Unmarshal(b, &out)
		return out, e
	}, allowConfig)
	mcpcontacts.Register(s, func(ctx context.Context, op string, in mcpcontacts.Input) (any, error) {
		if op == "timeline" {
			b, next, err := c.ContactTimelinePage(ctx, in.ID, in.Cursor, in.Limit)
			if err != nil {
				return nil, errors.New("contact timeline failed")
			}
			return map[string]any{"items": b, "next_cursor": next}, nil
		}
		b, e := c.ContactOperation(ctx, op, in.ID, in.List, in.Cursor, in.Search, mcpcontacts.Body(op, in))
		if e != nil {
			return nil, errors.New("contact operation failed")
		}
		var out any
		e = json.Unmarshal(b, &out)
		return out, e
	}, allowConfig)
	mcmptemplates.Register(s, func(ctx context.Context, op string, in mcmptemplates.Input) (any, error) {
		var b json.RawMessage
		var err error
		switch op {
		case "create", "update":
			if (op == "create" && in.ID != "") || (op == "update" && in.ID == "") {
				return nil, errors.New("invalid template id")
			}
			b, err = c.SaveTemplate(ctx, in.ID, in.Template)
		case "render":
			b, err = c.RenderTemplateLocale(ctx, in.ID, in.Variables, in.Locale)
		}
		if err != nil {
			return nil, err
		}
		var out map[string]any
		err = json.Unmarshal(b, &out)
		return out, err
	}, false, allowConfig)
	mcpproviders.Register(s, func(ctx context.Context, op string, in mcpproviders.Input) (any, error) {
		var b json.RawMessage
		var err error
		switch op {
		case "list":
			b, err = c.ListProviders(ctx)
		case "get":
			b, err = c.GetProvider(ctx, in.ID)
		case "add", "update":
			if (op == "add" && in.ID != "") || (op == "update" && in.ID == "") {
				return nil, errors.New("invalid provider id")
			}
			b, err = c.SaveProvider(ctx, in.ID, client.ProviderInput{Name: in.Name, ProviderConfig: in.Config})
		case "delete", "test", "set_default":
			action := op
			if op == "set_default" {
				action = "default"
			}
			b, err = c.ProviderAction(ctx, in.ID, action)
		}
		if err != nil {
			return nil, err
		}
		if len(b) == 0 || string(b) == "null" {
			return map[string]any{"ok": true}, nil
		}
		var out map[string]any
		err = json.Unmarshal(b, &out)
		return out, err
	}, allowConfig)
	return s
}

func result(b json.RawMessage, err error) (*mcp.CallToolResult, any, error) {
	if err != nil {
		return nil, nil, err
	}
	var out map[string]any
	if err = json.Unmarshal(b, &out); err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}
