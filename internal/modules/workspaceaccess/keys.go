package workspaceaccess

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Flenoq/flenoq-server/internal/modules/apikey"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("POST /v1/tenants/{tenant}/workspaces/{workspace}/keys", s.issue)
	m.HandleFunc("DELETE /v1/tenants/{tenant}/workspaces/{workspace}/keys/{key}", s.revoke)
}
func (s *Service) issue(w http.ResponseWriter, r *http.Request) {
	// Technical keys cannot mint other keys.
	if r.Header.Get("Authorization") != "" || s.Authorize(r, r.PathValue("tenant"), r.PathValue("workspace"), "keys:manage", true) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	var body struct {
		Name        string   `json:"name"`
		Permissions []string `json:"permissions"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || body.Name == "" || len(body.Name) > 200 || len(body.Permissions) == 0 {
		http.Error(w, "invalid request", 400)
		return
	}
	for _, p := range body.Permissions {
		if !ExtraPermission(p) && p != "campaigns:read" && p != "campaigns:write" && p != "messages:send" && p != "messages:read" && p != "test:read" && p != "templates:read" && p != "templates:write" && p != "providers:read" && p != "providers:manage" && p != "contacts:read" && p != "contacts:write" && p != "contacts:erase" && p != "lists:read" && p != "lists:write" && p != "events:read" && p != "events:write" && p != "segments:read" && p != "segments:write" && p != "tracking:read" && p != "tracking:manage" {
			http.Error(w, "invalid permission", 400)
			return
		}
	}
	secret, hash, err := apikey.Issue()
	if err != nil {
		http.Error(w, "operation failed", 500)
		return
	}
	var id string
	err = s.System.QueryRow(r.Context(), "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,$3,$4,$5) RETURNING id", r.PathValue("tenant"), r.PathValue("workspace"), body.Name, hash[:], body.Permissions).Scan(&id)
	if err != nil {
		http.Error(w, "operation failed", 500)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(201)
	_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "secret": secret})
}
func (s *Service) revoke(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" || s.Authorize(r, r.PathValue("tenant"), r.PathValue("workspace"), "keys:manage", true) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	tag, err := s.System.Exec(r.Context(), "UPDATE workspace_api_keys SET revoked_at=now() WHERE tenant_id=$1 AND workspace_id=$2 AND id=$3 AND revoked_at IS NULL", r.PathValue("tenant"), r.PathValue("workspace"), r.PathValue("key"))
	if err != nil {
		http.Error(w, "operation failed", 500)
		return
	}
	if tag.RowsAffected() == 0 {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(204)
}

// OpenForWorker is restricted to the trusted worker process, not HTTP callers.
func (s *Service) OpenForWorker(ctx context.Context, tenant, workspace string) (*pgxpool.Pool, error) {
	return s.open(ctx, tenant, workspace)
}

// AcquireVerified resolves a workspace after the caller has independently
// verified a signed, workspace-bound public capability or provider event.
func (s *Service) AcquireVerified(ctx context.Context, tenant, workspace string) (*pgxpool.Pool, func(), error) {
	return s.acquire(ctx, tenant, workspace)
}
