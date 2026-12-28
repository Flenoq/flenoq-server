package campaigns

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *Service) Register(m *http.ServeMux) {
	s.registerSources(m)
	p := "/v1/tenants/{tenant}/workspaces/{workspace}/campaigns"
	for pattern, op := range map[string]string{
		"GET " + p: "list", "POST " + p: "create", "POST " + p + "/preview": "preview",
		"GET " + p + "/{campaign}": "get", "PUT " + p + "/{campaign}": "update",
		"GET " + p + "/{campaign}/report": "report",
	} {
		m.HandleFunc(pattern, s.handle(op))
	}
	for _, op := range []string{"schedule", "pause", "resume", "cancel", "finalize", "retry", "test"} {
		m.HandleFunc("POST "+p+"/{campaign}/"+op, s.handle(op))
	}
}
func (s *Service) handle(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, ws, id := r.PathValue("tenant"), r.PathValue("workspace"), r.PathValue("campaign")
		if !validID(tenant) || !validID(ws) || (id != "" && !validID(id)) {
			http.NotFound(w, r)
			return
		}
		mutate := r.Method != "GET"
		db, release, e := s.Access.Acquire(r, tenant, ws, Permission(op), mutate)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		var in Input
		in.ID = id
		in.Variant = r.URL.Query().Get("variant")
		in.Cursor = r.URL.Query().Get("cursor")
		in.IdempotencyKey = r.Header.Get("Idempotency-Key")
		var body any
		switch op {
		case "create", "update", "preview":
			body = &in.Definition
		case "test":
			body = &struct {
				To        *string           `json:"to"`
				Variables map[string]string `json:"variables,omitempty"`
			}{&in.To, in.Variables}
		case "finalize":
			body = &struct {
				Winner *string `json:"winner"`
			}{&in.Winner}
		}
		if body != nil {
			d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
			d.DisallowUnknownFields()
			if d.Decode(body) != nil || d.Decode(&struct{}{}) != io.EOF {
				http.Error(w, "invalid request", 400)
				return
			}
		}
		s.respond(w, r, db, ws, op, in, func(p string) bool { return s.Access.Authorize(r, tenant, ws, p, mutate) == nil })
	}
}
func (s *Service) respond(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws, op string, in Input, auth func(string) bool) {
	w.Header().Set("Cache-Control", "no-store")
	out, e := s.Execute(r.Context(), db, ws, op, in, auth)
	if e != nil {
		switch {
		case errors.Is(e, ErrDenied):
			http.Error(w, "forbidden", 403)
		case errors.Is(e, ErrInvalid):
			http.Error(w, "invalid input", 400)
		case errors.Is(e, ErrMissing):
			http.Error(w, "not found", 404)
		case errors.Is(e, ErrConflict):
			http.Error(w, "state conflict", 409)
		default:
			http.Error(w, "operation failed", 500)
		}
		return
	}
	if out == nil {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
