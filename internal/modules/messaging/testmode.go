package messaging

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *Service) testMode(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := ReadMode(r.Context(), db)
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
func (s *Service) actor(w http.ResponseWriter, r *http.Request) (string, bool) {
	// Mode management requires a human session, not a technical key.
	if r.Header.Get("Authorization") != "" {
		http.Error(w, "forbidden", 403)
		return "", false
	}
	id, err := s.Access.Identity.User(r, true)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return "", false
	}
	return id, true
}
func (s *Service) setTestMode(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	actor, ok := s.actor(w, r)
	if !ok {
		return
	}
	var b struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &b) {
		return
	}
	if b.Enabled == nil {
		http.Error(w, "enabled required", 400)
		return
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(81492033)"); err != nil {
		failed(w)
		return
	}
	var current bool
	if err = tx.QueryRow(r.Context(), "SELECT test_mode FROM workspace_settings WHERE singleton FOR UPDATE").Scan(&current); err != nil {
		failed(w)
		return
	}
	if current != *b.Enabled {
		if _, err = tx.Exec(r.Context(), "UPDATE workspace_settings SET test_mode=$1 WHERE singleton", *b.Enabled); err != nil {
			failed(w)
			return
		}
		if *b.Enabled {
			if _, err = tx.Exec(r.Context(), "UPDATE messages SET status='held',released_once=false WHERE status='queued'"); err != nil {
				failed(w)
				return
			}
			if _, err = tx.Exec(r.Context(), "DELETE FROM delivery_jobs WHERE message_id IN (SELECT id FROM messages WHERE status='held')"); err != nil {
				failed(w)
				return
			}
		}
		action := "test-mode-disabled"
		if *b.Enabled {
			action = "test-mode-enabled"
		}
		if _, err = tx.Exec(r.Context(), "INSERT INTO workspace_audit(actor_id,action) VALUES($1,$2)", actor, action); err != nil {
			failed(w)
			return
		}
	}
	if tx.Commit(r.Context()) != nil {
		failed(w)
		return
	}
	response(w, 200, map[string]bool{"enabled": *b.Enabled})
}
func (s *Service) releaseHeld(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	s.changeHeld(w, r, db, true)
}
func (s *Service) discardHeld(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	s.changeHeld(w, r, db, false)
}
func (s *Service) changeHeld(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, release bool) {
	actor, ok := s.actor(w, r)
	if !ok {
		return
	}
	id := r.PathValue("message")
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
	status, action := "discarded", "message-discarded"
	if release {
		status = "queued"
		action = "message-released"
	}
	tag, err := tx.Exec(r.Context(), "UPDATE messages SET status=$2,released_once=$3 WHERE id=$1 AND status='held'", id, status, release)
	if err != nil {
		failed(w)
		return
	}
	if tag.RowsAffected() != 1 {
		http.Error(w, "message not held", 409)
		return
	}
	if release {
		if _, err = tx.Exec(r.Context(), "INSERT INTO delivery_jobs(message_id,available_at) SELECT id,greatest(now(),coalesce(campaign_not_before,now())) FROM messages WHERE id=$1", id); err != nil {
			failed(w)
			return
		}
	}
	if _, err = tx.Exec(r.Context(), "INSERT INTO workspace_audit(actor_id,action,message_id) VALUES($1,$2,$3)", actor, action, id); err != nil {
		failed(w)
		return
	}
	if tx.Commit(r.Context()) != nil {
		failed(w)
		return
	}
	response(w, 200, map[string]string{"id": id, "status": status})
}

func (s *Service) previewHeld(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if r.Header.Get("Authorization") != "" {
		http.Error(w, "forbidden", 403)
		return
	}
	actor, err := s.Access.Identity.User(r, false)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	var id, to, subject, body string
	err = db.QueryRow(r.Context(), "SELECT id,recipient,subject,html FROM messages WHERE id=$1 AND status='held'", r.PathValue("message")).Scan(&id, &to, &subject, &body)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err = db.Exec(r.Context(), "INSERT INTO workspace_audit(actor_id,action,message_id) VALUES($1,'message-previewed',$2)", actor, id); err != nil {
		failed(w)
		return
	}
	response(w, 200, map[string]string{"id": id, "to": to, "subject": subject, "html": body})
}
