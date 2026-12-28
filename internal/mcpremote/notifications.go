package mcpremote

import (
	"context"
	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type notificationInput struct {
	Key string `json:"key"`
}

func (s *Server) registerNotifications(server *mcp.Server, p mcpauth.Principal, acquire func(context.Context, string) (funcResult, error)) {
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	mcp.AddTool(server, &mcp.Tool{Name: "flenoq_notifications_list", Description: "List transactional notification definitions.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			a, e := acquire(ctx, "templates:read")
			if e != nil {
				return nil, nil, e
			}
			defer a.release()
			out, e := messaging.ListNotifications(ctx, a.db)
			return nil, out, safeError(e)
		})
	mcp.AddTool(server, &mcp.Tool{Name: "flenoq_notification_get", Description: "Read a transactional notification definition.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in notificationInput) (*mcp.CallToolResult, any, error) {
			a, e := acquire(ctx, "templates:read")
			if e != nil {
				return nil, nil, e
			}
			defer a.release()
			out, e := messaging.GetNotification(ctx, a.db, in.Key)
			return nil, out, safeError(e)
		})
	yes := true
	mcp.AddTool(server, &mcp.Tool{Name: "flenoq_notification_put", Description: "Create or update a notification definition. Obtain user approval before changing it.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes, IdempotentHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in messaging.Notification) (*mcp.CallToolResult, any, error) {
			a, e := acquire(ctx, "templates:write")
			if e != nil {
				return nil, nil, e
			}
			defer a.release()
			e = messaging.SaveNotification(ctx, a.db, in)
			if e == nil {
				auditDirect(ctx, a.db, p, "notifications", "put", "")
			}
			return nil, in, safeError(e)
		})
}
