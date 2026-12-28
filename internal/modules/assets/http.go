package assets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	Access *workspaceaccess.Service
	Store  *Store
}
type Asset struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Folder      string    `json:"folder"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	State       string    `json:"state"`
	Created     time.Time `json:"created_at"`
}
type handler func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)

func (s *Service) route(permission string, mutate bool, fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		db, release, err := s.Access.Acquire(r, r.PathValue("tenant"), r.PathValue("workspace"), permission, mutate)
		if err != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		if s.Store == nil {
			http.Error(w, "asset storage not configured", 503)
			return
		}
		fn(w, r, db, r.PathValue("workspace"))
	}
}
func (s *Service) Register(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}/assets"
	m.HandleFunc("GET "+p, s.route("assets:read", false, s.list))
	m.HandleFunc("POST "+p, s.route("assets:write", true, s.upload))
	m.HandleFunc("GET "+p+"/{asset}/url", s.route("assets:read", false, s.url))
	m.HandleFunc("PATCH "+p+"/{asset}", s.route("assets:write", true, s.move))
	m.HandleFunc("DELETE "+p+"/{asset}", s.route("assets:write", true, s.delete))
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "not found", 404)
		return
	}
	http.Error(w, "asset operation failed", 500)
}
func scan(row pgx.Row, a *Asset) error {
	return row.Scan(&a.ID, &a.Name, &a.Folder, &a.ContentType, &a.Size, &a.SHA256, &a.State, &a.Created)
}

const columns = "id,name,folder,content_type,size_bytes,sha256,state,created_at"

func (s *Service) list(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	rows, err := db.Query(r.Context(), "SELECT "+columns+" FROM assets ORDER BY created_at DESC,id LIMIT 100")
	if err != nil {
		fail(w, err)
		return
	}
	defer rows.Close()
	items := []Asset{}
	for rows.Next() {
		var a Asset
		if err = scan(rows, &a); err != nil {
			fail(w, err)
			return
		}
		items = append(items, a)
	}
	if err = rows.Err(); err != nil {
		fail(w, err)
		return
	}
	respond(w, items)
}
func (s *Service) upload(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	name, folder := r.URL.Query().Get("name"), r.URL.Query().Get("folder")
	if !validName(name) || !validFolder(folder) {
		http.Error(w, "invalid name or folder", 400)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBytes))
	if err != nil {
		http.Error(w, "invalid size", 413)
		return
	}
	typ, ok := inspect(data)
	if !ok {
		http.Error(w, "unsupported content type", 415)
		return
	}
	id, err := uuid.NewRandom()
	if err != nil {
		fail(w, err)
		return
	}
	key := objectKey(ws, id.String())
	_, err = db.Exec(r.Context(), `INSERT INTO assets(id,name,folder,content_type,size_bytes,sha256,object_key,state) VALUES($1,$2,$3,$4,$5,$6,$7,'pending')`, id.String(), name, folder, typ, len(data), digest(data), key)
	if err != nil {
		fail(w, err)
		return
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	defer tx.Rollback(context.Background())
	var state string
	err = tx.QueryRow(r.Context(), "SELECT state FROM assets WHERE id=$1 FOR UPDATE", id.String()).Scan(&state)
	if err != nil || state != "pending" {
		fail(w, err)
		return
	}
	if err = s.Store.put(r.Context(), key, data, typ); err != nil {
		http.Error(w, "storage unavailable; pending asset can be deleted", 503)
		return
	}
	var a Asset
	err = scan(tx.QueryRow(r.Context(), "UPDATE assets SET state='active' WHERE id=$1 RETURNING "+columns, id.String()), &a)
	if err != nil {
		fail(w, err)
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	respond(w, a)
}
func validID(r *http.Request) bool { _, err := uuid.Parse(r.PathValue("asset")); return err == nil }
func (s *Service) url(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if !validID(r) {
		http.Error(w, "invalid id", 400)
		return
	}
	var key string
	err := db.QueryRow(r.Context(), "SELECT object_key FROM assets WHERE id=$1 AND state='active'", r.PathValue("asset")).Scan(&key)
	if err != nil {
		fail(w, err)
		return
	}
	u, err := s.Store.signed(r.Context(), key)
	if err != nil {
		http.Error(w, "storage unavailable", 503)
		return
	}
	respond(w, map[string]any{"url": u, "expires_in": 300})
}
func (s *Service) move(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if !validID(r) {
		http.Error(w, "invalid id", 400)
		return
	}
	var input struct {
		Name   string `json:"name"`
		Folder string `json:"folder"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || !validName(input.Name) || !validFolder(input.Folder) {
		http.Error(w, "invalid metadata", 400)
		return
	}
	var a Asset
	err := scan(db.QueryRow(r.Context(), "UPDATE assets SET name=$2,folder=$3 WHERE id=$1 RETURNING "+columns, r.PathValue("asset"), input.Name, input.Folder), &a)
	if err != nil {
		fail(w, err)
		return
	}
	respond(w, a)
}
func (s *Service) delete(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if !validID(r) {
		http.Error(w, "invalid id", 400)
		return
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	defer tx.Rollback(context.Background())
	var key string
	err = tx.QueryRow(r.Context(), "SELECT object_key FROM assets WHERE id=$1 FOR UPDATE", r.PathValue("asset")).Scan(&key)
	if err != nil {
		fail(w, err)
		return
	}
	if err = s.Store.remove(r.Context(), key); err != nil {
		http.Error(w, "storage unavailable", 503)
		return
	}
	if _, err = tx.Exec(r.Context(), "DELETE FROM assets WHERE id=$1", r.PathValue("asset")); err != nil {
		fail(w, err)
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(204)
}
