package mcpsegments

import (
	"context"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Goal struct {
	Type     string   `json:"type"`
	Value    *float64 `json:"value,omitempty"`
	Currency string   `json:"currency,omitempty"`
}
type Input struct {
	ID           string
	Cursor       string
	Name         string
	ContactID    string
	Properties   map[string]any
	OccurredAt   string
	ExternalID   string
	Goal         *Goal
	Rules        map[string]any
	EligibleOnly bool
}
type Execute func(context.Context, string, Input) (any, error)
type idInput struct {
	ID string `json:"id"`
}
type memberInput struct {
	ID     string `json:"id"`
	Cursor string `json:"cursor,omitempty"`
}
type membersInput struct {
	ID           string `json:"id"`
	Cursor       string `json:"cursor,omitempty"`
	EligibleOnly bool   `json:"eligible_only,omitempty"`
}
type eventInput struct {
	ContactID  string         `json:"contact_id"`
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
	OccurredAt string         `json:"occurred_at,omitempty"`
	ExternalID string         `json:"external_id,omitempty"`
	Goal       *Goal          `json:"goal,omitempty"`
}
type segmentInput struct {
	Name  string         `json:"name"`
	Rules map[string]any `json:"rules"`
}
type updateInput struct {
	ID    string         `json:"id"`
	Name  string         `json:"name"`
	Rules map[string]any `json:"rules"`
}
type previewInput struct {
	Rules map[string]any `json:"rules"`
}
type empty struct{}
type cursorInput struct {
	Cursor string `json:"cursor,omitempty"`
}

func add[T any](s *mcp.Server, name, description string, write bool, execute Execute, op string, convert func(T) Input) {
	annotation := &mcp.ToolAnnotations{ReadOnlyHint: true}
	if write {
		yes := true
		annotation = &mcp.ToolAnnotations{DestructiveHint: &yes}
	}
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: description, Annotations: annotation},
		func(ctx context.Context, _ *mcp.CallToolRequest, in T) (*mcp.CallToolResult, any, error) {
			out, e := execute(ctx, op, convert(in))
			return nil, out, e
		})
}
func Register(s *mcp.Server, execute Execute, write bool) {
	add(s, "flenoq_contact_events", "Read a contact's custom events.", false, execute, "contact-events", func(x memberInput) Input { return Input{ID: x.ID, Cursor: x.Cursor} })
	add(s, "flenoq_segments_list", "List dynamic segments.", false, execute, "segment-list", func(x cursorInput) Input { return Input{Cursor: x.Cursor} })
	add(s, "flenoq_segment_get", "Read a segment definition.", false, execute, "segment-get", func(x idInput) Input { return Input{ID: x.ID} })
	add(s, "flenoq_segment_members", "List current segment members; eligible_only also requires list read access.", false, execute, "segment-members", func(x membersInput) Input { return Input{ID: x.ID, Cursor: x.Cursor, EligibleOnly: x.EligibleOnly} })
	add(s, "flenoq_segment_preview", "Count matching contacts without saving a segment.", false, execute, "segment-preview", func(x previewInput) Input { return Input{Rules: x.Rules} })
	if !write {
		return
	}
	desc := "Modify workspace data. Obtain explicit user approval before calling."
	add(s, "flenoq_event_create", desc, true, execute, "event-create", func(x eventInput) Input {
		return Input{ContactID: x.ContactID, Name: x.Name, Properties: x.Properties, OccurredAt: x.OccurredAt, ExternalID: x.ExternalID, Goal: x.Goal}
	})
	add(s, "flenoq_segment_create", desc, true, execute, "segment-create", func(x segmentInput) Input { return Input{Name: x.Name, Rules: x.Rules} })
	add(s, "flenoq_segment_update", desc, true, execute, "segment-update", func(x updateInput) Input { return Input{ID: x.ID, Name: x.Name, Rules: x.Rules} })
	add(s, "flenoq_segment_delete", desc, true, execute, "segment-delete", func(x idInput) Input { return Input{ID: x.ID} })
}
func Permission(op string) string {
	switch op {
	case "contact-events":
		return "events:read"
	case "event-create":
		return "events:write"
	case "segment-create", "segment-update", "segment-delete":
		return "segments:write"
	default:
		return "segments:read"
	}
}
func Body(op string, in Input) any {
	switch op {
	case "event-create":
		b := map[string]any{"contact_id": in.ContactID, "name": in.Name}
		if in.Properties != nil {
			b["properties"] = in.Properties
		}
		if in.OccurredAt != "" {
			b["occurred_at"] = in.OccurredAt
		}
		if in.ExternalID != "" {
			b["external_id"] = in.ExternalID
		}
		if in.Goal != nil {
			b["goal"] = in.Goal
		}
		return b
	case "segment-create", "segment-update":
		return map[string]any{"name": in.Name, "rules": in.Rules}
	case "segment-preview":
		return map[string]any{"rules": in.Rules}
	default:
		return nil
	}
}
