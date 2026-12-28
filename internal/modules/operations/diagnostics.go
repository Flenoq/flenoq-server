package operations

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Diagnostics expose only operational metadata, never message bodies, addresses,
// URLs, provider payloads, secrets, or raw errors.
type diagnostic struct {
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	ResourceID string    `json:"resource_id"`
	Kind       string    `json:"kind"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	Attempts   *int      `json:"attempts,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}
type diagnosticCursor struct {
	At   time.Time `json:"at"`
	ID   string    `json:"id"`
	Type string    `json:"type"`
}
type diagnosticFilter struct {
	Type, Status, Resource string
	Since, Until           *time.Time
	Cursor                 *diagnosticCursor
	Limit                  int
}
type diagnosticAccess struct{ Messages, Outgoing bool }

func validUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	id, err := uuid.Parse(v)
	return err == nil && strings.EqualFold(id.String(), v)
}
func diagnosticType(v string) bool { return v == "messages" || v == "incoming" || v == "outgoing" }
func diagnosticStatus(v string) bool {
	switch v {
	case "queued", "held", "processing", "accepted", "failed", "unknown", "discarded", "suppressed", "web_version_disabled", "unobserved", "delivered", "hard_bounce", "soft_bounce", "complaint", "rejected", "pending":
		return true
	}
	return false
}
func parseDiagnosticFilter(r *http.Request) (diagnosticFilter, bool) {
	q := r.URL.Query()
	f := diagnosticFilter{Type: q.Get("type"), Status: q.Get("status"), Resource: q.Get("resource_id"), Limit: 50}
	if f.Type == "" {
		f.Type = "all"
	}
	if f.Type != "all" && !diagnosticType(f.Type) || f.Status != "" && !diagnosticStatus(f.Status) || f.Resource != "" && !validUUID(f.Resource) {
		return f, false
	}
	if v := q.Get("limit"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 1 || n > 200 {
			return f, false
		}
		f.Limit = n
	}
	for _, part := range []struct {
		name string
		dest **time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v := q.Get(part.name); v != "" {
			t, e := time.Parse(time.RFC3339Nano, v)
			if e != nil {
				return f, false
			}
			*part.dest = &t
		}
	}
	if f.Since != nil && f.Until != nil && f.Since.After(*f.Until) {
		return f, false
	}
	if v := q.Get("cursor"); v != "" {
		if len(v) > 512 {
			return f, false
		}
		raw, e := base64.RawURLEncoding.DecodeString(v)
		if e != nil {
			return f, false
		}
		var c diagnosticCursor
		if json.Unmarshal(raw, &c) != nil || c.At.IsZero() || !validUUID(c.ID) || !diagnosticType(c.Type) {
			return f, false
		}
		f.Cursor = &c
	}
	return f, true
}
func diagnosticPermission(t string) string {
	switch t {
	case "messages", "incoming":
		return "messages:read"
	case "outgoing":
		return "webhooks:read"
	}
	return ""
}
func (s *Service) diagnostics(w http.ResponseWriter, r *http.Request) {
	f, ok := parseDiagnosticFilter(r)
	if !ok {
		bad(w)
		return
	}
	tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
	access := diagnosticAccess{}
	permission := ""
	if f.Type == "all" {
		if s.Access.Authorize(r, tenant, ws, "messages:read", false) == nil {
			access.Messages = true
			permission = "messages:read"
		}
		if s.Access.Authorize(r, tenant, ws, "webhooks:read", false) == nil {
			access.Outgoing = true
			if permission == "" {
				permission = "webhooks:read"
			}
		}
	} else {
		permission = diagnosticPermission(f.Type)
		access.Messages = f.Type == "messages" || f.Type == "incoming"
		access.Outgoing = f.Type == "outgoing"
	}
	if permission == "" {
		http.Error(w, "forbidden", 403)
		return
	}
	db, release, err := s.Access.Acquire(r, tenant, ws, permission, false)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	defer release()
	// Explicit type filters never query other sources, even with broader grants.
	items, next, err := queryDiagnostics(r.Context(), db, f, access)
	if err != nil {
		failed(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, map[string]any{"items": items, "next_cursor": next})
}

func safeFailureCode(v string) bool {
	if v == "" || len(v) > 64 || v[0] < 'a' || v[0] > 'z' {
		return false
	}
	for i := 1; i < len(v); i++ {
		c := v[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func safeDiagnostic(d *diagnostic, retryable bool, failureCode string) {
	if !diagnosticStatus(d.Status) {
		d.Status = "unknown"
	}
	switch d.Type {
	case "messages":
		d.Kind = "message"
	case "incoming":
		switch d.Kind {
		case "delivered", "hard_bounce", "soft_bounce", "complaint", "rejected":
		default:
			d.Kind = "other"
		}
	case "outgoing":
		switch d.Kind {
		case "message.queued", "message.held", "message.accepted", "message.failed", "message.unknown", "message.discarded", "delivery.delivered", "delivery.hard_bounce", "delivery.soft_bounce", "delivery.complaint", "automation.step":
		default:
			d.Kind = "other"
		}
	}
	d.Reason = "none"
	switch d.Status {
	case "hard_bounce":
		d.Reason = "recipient_rejected"
	case "soft_bounce":
		d.Reason = "temporary_delivery_failure"
	case "complaint":
		d.Reason = "recipient_complaint"
	case "rejected":
		d.Reason = "provider_rejected"
	case "suppressed":
		d.Reason = "suppression"
	case "web_version_disabled":
		d.Reason = "configuration_disabled"
	case "unknown":
		if d.Type == "messages" && safeFailureCode(failureCode) {
			d.Reason = failureCode
		} else {
			d.Reason = "outcome_unknown"
		}
	case "failed":
		if d.Type == "outgoing" {
			d.Reason = "attempts_exhausted"
		} else if safeFailureCode(failureCode) {
			d.Reason = failureCode
		} else if retryable {
			d.Reason = "retries_exhausted"
		} else {
			d.Reason = "operation_failed"
		}
	case "pending":
		if d.Attempts != nil && *d.Attempts > 0 {
			d.Reason = "retry_scheduled"
		} else {
			d.Reason = "awaiting_delivery"
		}
	}
}

func queryDiagnostics(ctx context.Context, db *pgxpool.Pool, f diagnosticFilter, a diagnosticAccess) ([]diagnostic, string, error) {
	messages := a.Messages && (f.Type == "all" || f.Type == "messages")
	incoming := a.Messages && (f.Type == "all" || f.Type == "incoming")
	outgoing := a.Outgoing && (f.Type == "all" || f.Type == "outgoing")
	var cursorAt any
	cursorID, cursorType := "", ""
	if f.Cursor != nil {
		cursorAt = f.Cursor.At
		cursorID = f.Cursor.ID
		cursorType = f.Cursor.Type
	}
	rows, err := db.Query(ctx, `WITH entries AS (
 SELECT m.id,'messages'::text AS type,m.id AS resource_id,'message'::text AS kind,
 CASE WHEN m.delivery_status<>'unobserved' THEN m.delivery_status ELSE m.status END AS status,
 j.attempts,m.created_at AS at,m.failure_retryable AS retryable,COALESCE(m.failure_code,'') AS failure_code
 FROM messages m LEFT JOIN delivery_jobs j ON j.message_id=m.id WHERE $1::boolean
 UNION ALL
 SELECT e.id,'incoming',e.message_id,e.kind,e.kind,NULL::integer,e.received_at,false,''
 FROM delivery_events e WHERE $2::boolean
 UNION ALL
 SELECT d.id,'outgoing',d.resource_id,d.kind,d.status,d.attempts,d.occurred_at,false,''
 FROM webhook_deliveries d WHERE $3::boolean
 )
 SELECT id,type,resource_id,kind,status,attempts,at,retryable,failure_code FROM entries
 WHERE ($4='' OR status=$4) AND ($5='' OR resource_id=nullif($5,'')::uuid)
 AND ($6::timestamptz IS NULL OR at >= $6) AND ($7::timestamptz IS NULL OR at <= $7)
 AND ($8::timestamptz IS NULL OR (at,id,type)<($8,$9::uuid,$10))
 ORDER BY at DESC,id DESC,type DESC LIMIT $11`, messages, incoming, outgoing, f.Status, f.Resource, f.Since, f.Until, cursorAt, func() string {
		if cursorID == "" {
			return "00000000-0000-0000-0000-000000000000"
		}
		return cursorID
	}(), cursorType, f.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := []diagnostic{}
	for rows.Next() {
		var d diagnostic
		var retryable bool
		var failureCode string
		if err = rows.Scan(&d.ID, &d.Type, &d.ResourceID, &d.Kind, &d.Status, &d.Attempts, &d.OccurredAt, &retryable, &failureCode); err != nil {
			return nil, "", err
		}
		safeDiagnostic(&d, retryable, failureCode)
		items = append(items, d)
	}
	if err = rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > f.Limit {
		items = items[:f.Limit]
		last := items[len(items)-1]
		raw, _ := json.Marshal(diagnosticCursor{At: last.OccurredAt, ID: last.ID, Type: last.Type})
		next = base64.RawURLEncoding.EncodeToString(raw)
	}
	return items, next, nil
}
