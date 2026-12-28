package mcpremote

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Flenoq/flenoq-server/internal/mcpdelivery"
	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func (s *Server) registerDelivery(server *mcp.Server, p mcpauth.Principal, acquire func(context.Context, string) (funcResult, error)) {
	mcpdelivery.Register(server, func(ctx context.Context, op string, in mcpdelivery.Input) (any, error) {
		permission := "tracking:manage"
		switch op {
		case "settings", "metrics", "domain", "message":
			permission = "tracking:read"
		case "get-ses":
			permission = "providers:read"
		case "set-ses", "delete-ses":
			permission = "providers:manage"
		}
		a, e := acquire(ctx, permission)
		if e != nil {
			return nil, e
		}
		defer a.release()
		if op == "consent" && (!p.Allows("contacts:write") || s.Access.CheckUser(ctx, p.User, p.Tenant, p.Workspace, "contacts:write") != nil) {
			return nil, errors.New("access denied")
		}
		if op == "message" && (!p.Allows("messages:read") || s.Access.CheckUser(ctx, p.User, p.Tenant, p.Workspace, "messages:read") != nil) {
			return nil, errors.New("access denied")
		}
		service := messaging.Service{Vault: s.Access.Vault}
		decode := func(v any) error {
			b, e := json.Marshal(in.Body)
			if e != nil {
				return e
			}
			return json.Unmarshal(b, v)
		}
		var out any
		switch op {
		case "message":
			out, e = messaging.ReadMessageDelivery(ctx, a.db, in.ID)
		case "settings":
			out, e = messaging.ReadTrackingSettings(ctx, a.db)
		case "metrics":
			out, e = messaging.ReadDeliveryMetrics(ctx, a.db)
		case "domain":
			out, e = messaging.ReadDomain(ctx, a.db)
		case "set-settings":
			var b messaging.TrackingSettings
			if e = decode(&b); e == nil {
				e = messaging.SaveTrackingSettings(ctx, a.db, b)
				out = b
			}
		case "set-domain":
			var b struct {
				Domain string `json:"domain"`
			}
			if e = decode(&b); e == nil {
				out, e = service.SaveDomain(ctx, a.db, p.Workspace, b.Domain)
			}
		case "verify-domain":
			e = messaging.VerifyDomain(ctx, a.db, p.Workspace)
		case "delete-domain":
			e = messaging.DeleteDomain(ctx, a.db)
		case "consent":
			var b struct {
				Allowed bool   `json:"allowed"`
				Source  string `json:"source"`
			}
			if e = decode(&b); e == nil {
				e = service.SaveTrackingConsent(ctx, a.db, in.ID, b.Allowed, b.Source)
			}
		case "get-ses":
			out, e = messaging.ReadSESSource(ctx, a.db, in.ID)
		case "set-ses":
			var b struct {
				Topic string `json:"topic_arn"`
			}
			if e = decode(&b); e == nil {
				e = messaging.SaveSESSource(ctx, a.db, in.ID, b.Topic)
			}
		case "delete-ses":
			e = messaging.DeleteSESSource(ctx, a.db, in.ID)
		default:
			e = errors.New("invalid operation")
		}
		if e != nil {
			return nil, safeError(e)
		}
		auditDirect(ctx, a.db, p, "delivery", op, in.ID)
		if out == nil {
			out = map[string]bool{"ok": true}
		}
		return out, nil
	}, true)
}
