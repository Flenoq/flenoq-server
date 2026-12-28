package mcpremote

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Flenoq/flenoq-server/internal/mcpsegments"
	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentation"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func decodeSegmentInput(v any, dst any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func (s *Server) registerSegments(server *mcp.Server, p mcpauth.Principal, acquire func(context.Context, string) (funcResult, error)) {
	mcpsegments.Register(server, func(ctx context.Context, op string, in mcpsegments.Input) (any, error) {
		a, err := acquire(ctx, mcpsegments.Permission(op))
		if err != nil {
			return nil, err
		}
		defer a.release()
		if (op == "segment-members" || op == "contact-events") && (!p.Allows("contacts:read") || s.Access.CheckUser(ctx, p.User, p.Tenant, p.Workspace, "contacts:read") != nil) {
			return nil, errors.New("insufficient scope")
		}
		if op == "segment-members" && in.EligibleOnly && (!p.Allows("lists:read") || s.Access.CheckUser(ctx, p.User, p.Tenant, p.Workspace, "lists:read") != nil) {
			return nil, errors.New("insufficient scope")
		}
		authorizeRules := func(rule segmentation.Rule) error {
			if _, _, err := segmentation.Compile(rule); err != nil {
				return errors.New("invalid request")
			}
			for _, permission := range segmentrules.RequiredPermissions(rule) {
				if !p.Allows(permission) || s.Access.CheckUser(ctx, p.User, p.Tenant, p.Workspace, permission) != nil {
					return errors.New("insufficient scope")
				}
			}
			return nil
		}
		store := segmentation.Store{}
		var out any
		switch op {
		case "contact-events":
			out, err = store.Events(ctx, a.db, in.ID, in.Cursor)
		case "event-create":
			var body segmentation.EventInput
			if decodeSegmentInput(mcpsegments.Body(op, in), &body) != nil {
				return nil, errors.New("invalid request")
			}
			out, err = store.Record(ctx, a.db, body)
		case "segment-list":
			out, err = store.List(ctx, a.db, in.Cursor)
		case "segment-get":
			out, err = store.Get(ctx, a.db, in.ID)
		case "segment-members":
			segment, getErr := store.Get(ctx, a.db, in.ID)
			if getErr != nil {
				return nil, safeError(getErr)
			}
			if err := authorizeRules(segment.Rules); err != nil {
				return nil, err
			}
			if in.EligibleOnly {
				out, err = store.MembersForSegment(ctx, a.db, p.Workspace, segment, in.Cursor, s.Access.Vault)
			} else {
				out, err = store.MembersForSegment(ctx, a.db, "", segment, in.Cursor, nil)
			}
		case "segment-preview":
			var rules segmentation.Rule
			if decodeSegmentInput(in.Rules, &rules) != nil {
				return nil, errors.New("invalid request")
			}
			if err := authorizeRules(rules); err != nil {
				return nil, err
			}
			var count int64
			count, err = store.Preview(ctx, a.db, rules)
			out = map[string]any{"count": count, "evaluated_at": time.Now().UTC()}
		case "segment-create", "segment-update":
			if op == "segment-update" && in.ID == "" {
				return nil, errors.New("invalid request")
			}
			var body segmentation.SegmentInput
			if decodeSegmentInput(mcpsegments.Body(op, in), &body) != nil {
				return nil, errors.New("invalid request")
			}
			if err := authorizeRules(body.Rules); err != nil {
				return nil, err
			}
			out, err = store.Save(ctx, a.db, in.ID, body)
		case "segment-delete":
			err = store.Delete(ctx, a.db, in.ID)
			out = map[string]bool{"ok": err == nil}
		default:
			return nil, errors.New("invalid operation")
		}
		if err != nil {
			return nil, safeError(err)
		}
		id := in.ID
		if op == "event-create" {
			id = in.ContactID
		}
		auditDirect(ctx, a.db, p, "segments", op, id, out)
		return out, nil
	}, true)
}
