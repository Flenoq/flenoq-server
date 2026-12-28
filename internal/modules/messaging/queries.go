package messaging

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *Service) render(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b struct {
		Variables map[string]string `json:"variables"`
		Locale    string            `json:"locale,omitempty"`
	}
	if !decode(w, r, &b) {
		return
	}
	out, err := RenderTemplateLocale(r.Context(), db, r.PathValue("template"), b.Variables, b.Locale)
	if errors.Is(err, ErrTemplateNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "invalid template variables or compilation", 400)
		return
	}
	response(w, 200, out)
}

type cursor struct {
	At time.Time `json:"at"`
	ID string    `json:"id"`
}

// ReadHistory is shared by the HTTP and delegated MCP read paths after authorization.
func ReadHistory(ctx context.Context, db *pgxpool.Pool, raw, status, notification, origin string) (map[string]any, int) {
	var before *time.Time
	var id *string
	if raw != "" {
		b, err := base64.RawURLEncoding.DecodeString(raw)
		var c cursor
		if err != nil || json.Unmarshal(b, &c) != nil || c.At.IsZero() || c.ID == "" {
			return nil, 400
		}
		before = &c.At
		id = &c.ID
	}
	switch status {
	case "", "queued", "processing", "accepted", "failed", "unknown", "held", "discarded":
	default:
		return nil, 400
	}
	if notification != "" && !notificationKey.MatchString(notification) {
		return nil, 400
	}
	switch origin {
	case "", "transactional", "other":
	default:
		return nil, 400
	}
	rows, err := db.Query(ctx, `SELECT id,status,created_at,delivery_status,
 COALESCE((SELECT name FROM smtp_providers WHERE id=COALESCE(messages.provider_id,messages.requested_provider_id)), ''),
 recipient, subject, COALESCE(notification_key, '')
 FROM messages
 WHERE ($1::timestamptz IS NULL OR (created_at,id)<($1,$2::uuid))
 AND ($3::text='' OR status=$3)
 AND ($4::text='' OR COALESCE(notification_key,'')=$4)
 AND ($5::text='' OR ($5='transactional' AND COALESCE(notification_key,'')<>'') OR ($5='other' AND COALESCE(notification_key,'')=''))
 ORDER BY created_at DESC,id DESC LIMIT 101`, before, id, status, notification, origin)
	if err != nil {
		return nil, 500
	}
	defer rows.Close()
	type item struct {
		ID              string    `json:"id"`
		Status          string    `json:"status"`
		CreatedAt       time.Time `json:"created_at"`
		DeliveryStatus  string    `json:"delivery_status"`
		Provider        string    `json:"provider,omitempty"`
		Recipient       string    `json:"recipient"`
		Subject         string    `json:"subject"`
		NotificationKey string    `json:"notification_key,omitempty"`
	}
	items := []item{}
	for rows.Next() {
		var x item
		if rows.Scan(&x.ID, &x.Status, &x.CreatedAt, &x.DeliveryStatus, &x.Provider, &x.Recipient, &x.Subject, &x.NotificationKey) != nil {
			return nil, 500
		}
		items = append(items, x)
	}
	if rows.Err() != nil {
		return nil, 500
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		last := items[99]
		b, _ := json.Marshal(cursor{last.CreatedAt, last.ID})
		next = base64.RawURLEncoding.EncodeToString(b)
	}
	return map[string]any{"items": items, "next_cursor": next}, 200
}
func (s *Service) history(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, status := ReadHistory(r.Context(), db, r.URL.Query().Get("cursor"), r.URL.Query().Get("status"), r.URL.Query().Get("notification"), r.URL.Query().Get("origin"))
	if status != 200 {
		http.Error(w, "invalid request or operation failed", status)
		return
	}
	response(w, 200, out)
}
