// Package operations exposes workspace audit and opt-in retention controls.
package operations

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct{ Access *workspaceaccess.Service }
type handler func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)

func (s *Service) route(permission string, mutate bool, fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Only human sessions or audience-bound CLI grants may access operations.
		actor, err := s.Access.HumanActor(r, r.PathValue("tenant"), r.PathValue("workspace"), permission, mutate)
		if err != nil {
			http.Error(w, "forbidden", 403)
			return
		}

		db, release, err := s.Access.Acquire(r, r.PathValue("tenant"), r.PathValue("workspace"), permission, mutate)
		if err != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, actor)
	}
}
func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /v1/tenants/{tenant}/retention", s.tenantPolicies)
	m.HandleFunc("PUT /v1/tenants/{tenant}/retention/{category}", s.tenantPolicySet)
	p := "/v1/tenants/{tenant}/workspaces/{workspace}"
	m.HandleFunc("GET "+p+"/diagnostics", s.diagnostics)
	m.HandleFunc("GET "+p+"/audit", s.route("audit:read", false, s.audit))
	m.HandleFunc("GET "+p+"/retention-jobs", s.route("retention:manage", false, s.jobs))
	m.HandleFunc("GET "+p+"/retention", s.route("retention:manage", false, s.policies))
	m.HandleFunc("PUT "+p+"/retention/{category}", s.route("retention:manage", true, s.policy))
	m.HandleFunc("POST "+p+"/retention/{category}/preview", s.route("retention:manage", true, s.preview))
	m.HandleFunc("POST "+p+"/retention-jobs/{job}/confirm", s.route("retention:manage", true, s.confirm))
	m.HandleFunc("POST "+p+"/retention-jobs/{job}/cancel", s.route("retention:manage", true, s.cancel))
	m.HandleFunc("POST "+p+"/retention-jobs/{job}/execute", s.route("retention:manage", true, s.execute))
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func bad(w http.ResponseWriter)    { http.Error(w, "invalid request", 400) }
func failed(w http.ResponseWriter) { http.Error(w, "operation failed", 500) }
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		bad(w)
		return false
	}
	return true
}

type auditEntry struct {
	ID         string    `json:"id"`
	Actor      string    `json:"actor_id"`
	Action     string    `json:"action"`
	ActorKind  string    `json:"actor_kind"`
	Resource   string    `json:"resource"`
	ResourceID *string   `json:"resource_id"`
	Message    *string   `json:"message_id"`
	Created    time.Time `json:"created_at"`
}

func (s *Service) audit(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	limit := 50
	if q := r.URL.Query().Get("limit"); q != "" {
		n, e := strconv.Atoi(q)
		if e != nil || n < 1 || n > 200 {
			bad(w)
			return
		}
		limit = n
	}
	// Cursor is a UUID from the same workspace; ordering includes id for ties.
	cursor := r.URL.Query().Get("cursor")
	rows, err := db.Query(r.Context(), `SELECT id,actor_id,action,message_id,created_at,actor_kind,resource,resource_id FROM workspace_audit
 WHERE ($1='' OR action=$1) AND ($2='' OR (created_at,id)<(SELECT created_at,id FROM workspace_audit WHERE id=nullif($2,'')::uuid))
 AND ($3='' OR actor_id=nullif($3,'')::uuid)
 ORDER BY created_at DESC,id DESC LIMIT $4`, r.URL.Query().Get("action"), cursor, r.URL.Query().Get("actor"), limit)
	if err != nil {
		bad(w)
		return
	}
	defer rows.Close()
	items := []auditEntry{}
	for rows.Next() {
		var e auditEntry
		if rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Message, &e.Created, &e.ActorKind, &e.Resource, &e.ResourceID) != nil {
			failed(w)
			return
		}
		items = append(items, e)
	}
	if rows.Err() != nil {
		failed(w)
		return
	}
	next := ""
	if len(items) == limit {
		next = items[len(items)-1].ID
	}
	respond(w, map[string]any{"items": items, "next_cursor": next})
}
func category(c string) bool { return c == "message-content" || c == "tracking" }
func audit(ctx context.Context, tx interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, actor, action string) error {
	_, err := tx.Exec(ctx, "INSERT INTO workspace_audit(actor_id,action) VALUES($1,$2)", actor, action)
	return err
}
