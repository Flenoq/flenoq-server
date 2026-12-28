package segmentation

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	Store
	Access *workspaceaccess.Service
}
type operation func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)

func (s *Service) route(permission string, mutate bool, fn operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
		if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(ws) {
			http.NotFound(w, r)
			return
		}
		for _, k := range []string{"contact", "segment"} {
			if v := r.PathValue(k); v != "" && !uuidPattern.MatchString(v) {
				http.NotFound(w, r)
				return
			}
		}
		db, release, e := s.Access.Acquire(r, tenant, ws, permission, mutate)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, ws)
	}
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}
func result(w http.ResponseWriter, v any, e error) {
	if e != nil {
		switch {
		case errors.Is(e, ErrInvalid):
			http.Error(w, "invalid input", 400)
		case errors.Is(e, ErrMissing):
			http.Error(w, "not found", 404)
		case errors.Is(e, ErrConflict):
			http.Error(w, "idempotency conflict", 409)
		default:
			http.Error(w, "operation failed", 500)
		}
		return
	}
	if v == nil {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Service) Register(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}"
	m.HandleFunc("POST "+p+"/events", s.route("events:write", true, s.record))
	m.HandleFunc("GET "+p+"/contacts/{contact}/events", s.route("events:read", false, s.events))
	m.HandleFunc("GET "+p+"/segments", s.route("segments:read", false, s.list))
	m.HandleFunc("POST "+p+"/segments", s.route("segments:write", true, s.save))
	m.HandleFunc("GET "+p+"/segments/{segment}", s.route("segments:read", false, s.get))
	m.HandleFunc("PUT "+p+"/segments/{segment}", s.route("segments:write", true, s.save))
	m.HandleFunc("DELETE "+p+"/segments/{segment}", s.route("segments:write", true, s.delete))
	m.HandleFunc("POST "+p+"/segments/preview", s.route("segments:read", true, s.preview))
	m.HandleFunc("GET "+p+"/segments/{segment}/members", s.route("segments:read", false, s.members))
}
func (s *Service) record(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in EventInput
	if !decode(w, r, &in) {
		return
	}
	out, e := s.Record(r.Context(), db, in)
	result(w, out, e)
}
func (s *Service) events(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	// Contact existence and data require contact read permission.
	if s.Access.Authorize(r, r.PathValue("tenant"), r.PathValue("workspace"), "contacts:read", false) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	out, e := s.Events(r.Context(), db, r.PathValue("contact"), r.URL.Query().Get("cursor"))
	result(w, out, e)
}
func (s *Service) list(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, e := s.List(r.Context(), db, r.URL.Query().Get("cursor"))
	result(w, out, e)
}
func (s *Service) get(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, e := s.Get(r.Context(), db, r.PathValue("segment"))
	result(w, out, e)
}

// authorizeRules checks all data sources before evaluating or saving a rule.
func (s *Service) authorizeRules(w http.ResponseWriter, r *http.Request, rule Rule) bool {
	if _, _, e := Compile(rule); e != nil {
		result(w, nil, e)
		return false
	}
	for _, permission := range segmentrules.RequiredPermissions(rule) {
		if s.Access.Authorize(r, r.PathValue("tenant"), r.PathValue("workspace"), permission, false) != nil {
			http.Error(w, "forbidden", 403)
			return false
		}
	}
	return true
}
func (s *Service) save(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in SegmentInput
	if !decode(w, r, &in) {
		return
	}
	if !s.authorizeRules(w, r, in.Rules) {
		return
	}
	out, e := s.Save(r.Context(), db, r.PathValue("segment"), in)
	result(w, out, e)
}
func (s *Service) delete(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	result(w, nil, s.Delete(r.Context(), db, r.PathValue("segment")))
}
func (s *Service) preview(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in struct {
		Rules Rule `json:"rules"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !s.authorizeRules(w, r, in.Rules) {
		return
	}
	count, e := s.Preview(r.Context(), db, in.Rules)
	result(w, map[string]any{"count": count, "evaluated_at": time.Now().UTC()}, e)
}
func (s *Service) members(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if s.Access.Authorize(r, r.PathValue("tenant"), ws, "contacts:read", false) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	seg, e := s.Get(r.Context(), db, r.PathValue("segment"))
	if e != nil {
		result(w, nil, e)
		return
	}
	if !s.authorizeRules(w, r, seg.Rules) {
		return
	}
	switch r.URL.Query().Get("eligible_only") {
	case "":
		out, err := s.MembersForSegment(r.Context(), db, "", seg, r.URL.Query().Get("cursor"), nil)
		result(w, out, err)
	case "true":
		if s.Access.Authorize(r, r.PathValue("tenant"), ws, "lists:read", false) != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		out, err := s.MembersForSegment(r.Context(), db, ws, seg, r.URL.Query().Get("cursor"), s.Access.Vault)
		result(w, out, err)
	default:
		http.Error(w, "invalid request", 400)
	}
}
