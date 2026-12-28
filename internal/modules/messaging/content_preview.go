package messaging

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Content is intentionally not exposed through message metadata or technical
// credentials. A privileged human session must explicitly request and audit it.
func (s *Service) registerContentPreview(m *http.ServeMux, p string) {
	m.HandleFunc("GET "+p+"/messages/{message}/content", s.route("test:manage", false, s.sentContent))
}

func (s *Service) sentContent(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if r.Header.Get("Authorization") != "" {
		http.Error(w, "forbidden", 403)
		return
	}
	actor, err := s.Access.Identity.User(r, false)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	out, err := readSentContent(r.Context(), db, r.PathValue("message"), actor)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}

func readSentContent(ctx context.Context, db *pgxpool.Pool, id, actor string) (map[string]string, error) {
	if !templateUUID(id) {
		return nil, pgx.ErrNoRows
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	var found, subject, body, text string
	err = tx.QueryRow(ctx, `SELECT id,subject,html,COALESCE(text_body,'') FROM messages
  WHERE id=$1 AND status IN ('accepted','unknown') AND content_redacted_at IS NULL FOR SHARE`, id).Scan(&found, &subject, &body, &text)
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO workspace_audit(actor_id,action,message_id) VALUES($1,'sent-content-viewed',$2)", actor, found); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return map[string]string{"id": found, "subject": subject, "html": body, "text": text}, nil
}
