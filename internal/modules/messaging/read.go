package messaging

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ReadMode and ReadMessage expose the same read models as the HTTP API.
func ReadMode(ctx context.Context, db *pgxpool.Pool) (map[string]bool, error) {
	var enabled bool
	err := db.QueryRow(ctx, "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&enabled)
	return map[string]bool{"enabled": enabled}, err
}
func ReadMessage(ctx context.Context, db *pgxpool.Pool, id string) (map[string]any, error) {
	var found, status, delivery, provider, recipient, subject, notification, failure string
	var created time.Time
	var smtpCode *int
	err := db.QueryRow(ctx, `SELECT id,status,delivery_status,COALESCE((SELECT name FROM smtp_providers WHERE id=COALESCE(messages.provider_id,messages.requested_provider_id)), ''),recipient,subject,created_at,COALESCE(notification_key,''),COALESCE(failure_code,''),smtp_code FROM messages WHERE id=$1`, id).Scan(&found, &status, &delivery, &provider, &recipient, &subject, &created, &notification, &failure, &smtpCode)
	out := map[string]any{"id": found, "status": status, "delivery_status": delivery, "provider": provider, "recipient": recipient, "subject": subject, "created_at": created.UTC().Format(time.RFC3339Nano), "notification_key": notification, "failure_code": failure}
	if smtpCode != nil {
		out["smtp_code"] = *smtpCode
	}
	return out, err
}
