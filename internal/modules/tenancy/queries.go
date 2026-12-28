package tenancy

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"
)

func (s *Service) listTenants(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, false)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT t.id,t.name,m.role FROM tenants t JOIN effective_tenant_memberships m
 ON m.tenant_id=t.id WHERE m.user_id=$1 ORDER BY t.created_at`, user)
	if err != nil {
		respondError(w, err)
		return
	}
	defer rows.Close()
	type item struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Role string `json:"role"`
	}
	result := []item{}
	for rows.Next() {
		var x item
		if err = rows.Scan(&x.ID, &x.Name, &x.Role); err != nil {
			respondError(w, err)
			return
		}
		result = append(result, x)
	}
	if rows.Err() != nil {
		respondError(w, rows.Err())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}
func (s *Service) listWorkspaces(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, false)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	tenant := r.PathValue("tenant")
	var role string
	if err = s.db.QueryRow(r.Context(), "SELECT role FROM effective_tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user).Scan(&role); err != nil {
		respondError(w, ErrDenied)
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT w.id,w.name,w.state FROM workspaces w WHERE w.tenant_id=$1
 AND ($3 IN ('owner','admin') OR EXISTS(SELECT 1 FROM effective_workspace_memberships m WHERE m.workspace_id=w.id AND m.user_id=$2))
 ORDER BY w.created_at`, tenant, user, role)
	if err != nil {
		respondError(w, err)
		return
	}
	defer rows.Close()
	type item struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		State string `json:"state"`
	}
	result := []item{}
	for rows.Next() {
		var x item
		if err = rows.Scan(&x.ID, &x.Name, &x.State); err != nil {
			respondError(w, err)
			return
		}
		result = append(result, x)
	}
	if rows.Err() != nil {
		respondError(w, rows.Err())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

func (s *Service) changeMember(ctx context.Context, user, tenant, target, role string) error {
	if user == target || (role != "" && role != "admin" && role != "member") {
		return ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var id, actor, previous string
	if err = tx.QueryRow(ctx, "SELECT id FROM tenants WHERE id=$1 FOR UPDATE", tenant).Scan(&id); err != nil {
		return ErrDenied
	}
	if err = tx.QueryRow(ctx, "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user).Scan(&actor); err != nil {
		return ErrDenied
	}
	if err = tx.QueryRow(ctx, "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, target).Scan(&previous); err != nil {
		return ErrDenied
	}
	if previous == "owner" || (actor != "owner" && (actor != "admin" || previous != "member" || role != "")) {
		return ErrDenied
	}
	if role == "" {
		if _, err = tx.Exec(ctx, "DELETE FROM workspace_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, target); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, target)
	} else {
		_, err = tx.Exec(ctx, "UPDATE tenant_memberships SET role=$3 WHERE tenant_id=$1 AND user_id=$2", tenant, target, role)
	}
	if err != nil && err != pgx.ErrNoRows {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Service) updateMember(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	var b struct {
		Role string `json:"role"`
	}
	role := ""
	if r.Method == "PUT" {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&b) != nil || b.Role == "" {
			http.Error(w, "invalid request", 400)
			return
		}
		role = b.Role
	}
	if err = s.changeMember(r.Context(), user, r.PathValue("tenant"), r.PathValue("user"), role); err != nil {
		respondError(w, err)
		return
	}
	w.WriteHeader(204)
}
