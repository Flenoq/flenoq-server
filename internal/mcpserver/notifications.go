package mcpserver

import (
	"context"
	"errors"
	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type notificationInput struct {
	Key string `json:"key"`
}
type notificationPut struct {
	Key string `json:"key"`
	client.NotificationInput
}

func registerNotifications(s *mcp.Server, c *client.Client, allowConfig bool) {
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_notifications_list", Description: "List notification definitions.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			b, e := c.Notifications(ctx, "", nil)
			return result(b, e)
		})
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_notification_get", Description: "Read a notification definition.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in notificationInput) (*mcp.CallToolResult, any, error) {
			b, e := c.Notifications(ctx, in.Key, nil)
			return result(b, e)
		})
	if allowConfig {
		yes := true
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_notification_put", Description: "Update a notification definition with user approval.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes, IdempotentHint: true}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in notificationPut) (*mcp.CallToolResult, any, error) {
				if in.Key == "" {
					return nil, nil, errors.New("key required")
				}
				b, e := c.Notifications(ctx, in.Key, &in.NotificationInput)
				return result(b, e)
			})
	}
}
