package messaging

import (
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Only the public configuration is selected; the encrypted password is never read.
func (s *Service) readProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var raw []byte
	err := db.QueryRow(r.Context(), "SELECT config FROM smtp_providers WHERE is_default").Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		response(w, 200, map[string]any{"configured": false})
		return
	}
	var config SMTPConfig
	if err != nil || json.Unmarshal(raw, &config) != nil {
		failed(w)
		return
	}
	response(w, 200, map[string]any{"configured": true, "config": config})
}

func (s *Service) listTemplates(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := ListTemplates(r.Context(), db, r.URL.Query().Get("cursor"))
	if errors.Is(err, ErrTemplateInvalid) {
		http.Error(w, "invalid cursor", 400)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
func (s *Service) readTemplate(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := GetTemplate(r.Context(), db, r.PathValue("template"))
	if errors.Is(err, ErrTemplateNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
