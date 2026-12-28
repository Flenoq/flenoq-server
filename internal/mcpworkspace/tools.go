package mcpworkspace

import (
	"context"
	"github.com/Flenoq/flenoq-server/internal/workspaceops"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Execute func(context.Context, workspaceops.Input, bool) (any, error)

func Register(s *mcp.Server, execute Execute, write bool) {
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	desc := "Workspace operations. Read: providers.ses_reputation, campaign_sources.list, web_version.get, metrics.overview, senders.list/policy, brand.get, providers.purposes, assets.list/url, webhooks.list/deliveries, automations.list/get/runs, analytics.settings/report/annotations. Supply operation and optional id, child_id, query."
	mcp.AddTool(s, &mcp.Tool{Name: "flenoq_workspace_read", Description: desc, Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in workspaceops.Input) (*mcp.CallToolResult, any, error) {
			v, e := execute(ctx, in, false)
			return nil, v, e
		})
	if write {
		yes := true
		mcp.AddTool(s, &mcp.Tool{Name: "flenoq_workspace_write", Description: "Modify workspace resources with approval. Operations: campaign_sources.create/update/delete, web_version.set, senders.create/verify/delete/set_policy, brand.set, providers.transactional/marketing, assets.move/delete, webhooks.create/update/delete/rotate, automations.create/update/pause/resume/cancel, analytics.configure/annotate/delete_annotation/identify. Body is JSON matching the API.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in workspaceops.Input) (*mcp.CallToolResult, any, error) {
				v, e := execute(ctx, in, true)
				return nil, v, e
			})
	}
}
