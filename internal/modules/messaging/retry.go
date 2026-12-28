package messaging

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *Service) retryMessage(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	id := r.PathValue("message")
	if !validProviderID(id) {
		http.NotFound(w, r)
		return
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock_shared(81492033)"); err != nil {
		failed(w)
		return
	}
	var status, recipient string
	var campaign *string
	var redacted bool
	err = tx.QueryRow(r.Context(), `SELECT status,recipient,campaign_id::text,content_redacted_at IS NOT NULL FROM messages WHERE id=$1 FOR UPDATE`, id).Scan(&status, &recipient, &campaign, &redacted)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	if status != "failed" || redacted || recipient == "" {
		http.Error(w, "message not retryable", 409)
		return
	}
	if campaign != nil {
		var running bool
		if err = tx.QueryRow(r.Context(), "SELECT status='running' FROM campaigns WHERE id=$1", *campaign).Scan(&running); err != nil || !running {
			http.Error(w, "message not retryable", 409)
			return
		}
	}
	var testMode bool
	if err = tx.QueryRow(r.Context(), "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&testMode); err != nil {
		failed(w)
		return
	}
	next := "queued"
	if testMode {
		next = "held"
	}
	if _, err = tx.Exec(r.Context(), `UPDATE messages SET status=$2,failure_retryable=false,failure_code='',smtp_code=NULL,delivery_status='unobserved' WHERE id=$1`, id, next); err != nil {
		failed(w)
		return
	}
	if next == "queued" {
		if _, err = tx.Exec(r.Context(), "INSERT INTO delivery_jobs(message_id,available_at) SELECT id,greatest(now(),coalesce(campaign_not_before,now())) FROM messages WHERE id=$1", id); err != nil {
			failed(w)
			return
		}
	}
	if s.Access != nil && s.Access.Identity != nil && r.Header.Get("Authorization") == "" {
		if actor, e := s.Access.Identity.User(r, true); e == nil {
			if _, err = tx.Exec(r.Context(), "INSERT INTO workspace_audit(actor_id,action,message_id) VALUES($1,'message-retried',$2)", actor, id); err != nil {
				failed(w)
				return
			}
		}
	}
	if tx.Commit(r.Context()) != nil {
		failed(w)
		return
	}
	response(w, 200, map[string]string{"id": id, "status": next})
}
