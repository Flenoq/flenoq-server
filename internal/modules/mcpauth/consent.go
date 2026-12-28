package mcpauth

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
)

func (s *Service) access() *workspaceaccess.Service { return &workspaceaccess.Service{System: s.DB} }

type workspace struct {
	Tenant     string `json:"tenant_id"`
	TenantName string `json:"tenant_name"`
	ID         string `json:"id"`
	Name       string `json:"name"`
}

func (s *Service) choices(ctx context.Context, user string, scope []string) ([]workspace, error) {
	rows, e := s.DB.Query(ctx, `SELECT w.tenant_id,t.name,w.id,w.name,
 CASE WHEN tm.role='owner' THEN 'owner'
 WHEN tm.role='admin' AND (wm.role IS NULL OR wm.role<>'owner') THEN 'admin'
 ELSE COALESCE(wm.role,'') END
 FROM workspaces w JOIN tenants t ON t.id=w.tenant_id
 LEFT JOIN effective_tenant_memberships tm ON tm.tenant_id=w.tenant_id AND tm.user_id=$1
 LEFT JOIN effective_workspace_memberships wm ON wm.tenant_id=w.tenant_id AND wm.workspace_id=w.id AND wm.user_id=$1
 WHERE w.state='active' AND (tm.role IN ('owner','admin') OR wm.role IS NOT NULL)
 ORDER BY t.name,w.name`, user)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []workspace{}
	for rows.Next() {
		var x workspace
		var role string
		if e = rows.Scan(&x.Tenant, &x.TenantName, &x.ID, &x.Name, &role); e != nil {
			return nil, e
		}
		allowed := true
		for _, p := range scope {
			if !workspaceaccess.RoleAllows(role, p) {
				allowed = false
				break
			}
		}
		if allowed {
			out = append(out, x)
		}
	}
	return out, rows.Err()
}
func (s *Service) consentInfo(w http.ResponseWriter, r *http.Request) {
	user, e := s.Identity.User(r, false)
	if e != nil {
		problem(w, 401, "unauthorized")
		return
	}
	request := r.PathValue("request")
	if !opaquePattern.MatchString(request) {
		problem(w, 400, "invalid_request")
		return
	}
	var name string
	var redirect, resource string
	var scope []string
	e = s.DB.QueryRow(r.Context(), `SELECT c.name,q.scopes,q.redirect_uri,q.resource FROM mcp_oauth_requests q JOIN mcp_oauth_clients c ON c.id=q.client_id
 WHERE q.request_hash=$1 AND q.expires_at>now() AND q.code_hash IS NULL`, digest(request)).Scan(&name, &scope, &redirect, &resource)
	if e != nil {
		problem(w, 400, "invalid_request")
		return
	}
	spaces, e := s.choices(r.Context(), user, scope)
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	write(w, 200, map[string]any{"client_name": name, "redirect_uri": redirect, "resource": resource, "scopes": scope, "workspaces": spaces})
}
func (s *Service) consent(w http.ResponseWriter, r *http.Request) {
	user, e := s.Identity.User(r, true)
	if e != nil {
		problem(w, 403, "forbidden")
		return
	}
	request := r.PathValue("request")
	var b struct {
		Approve   bool   `json:"approve"`
		Tenant    string `json:"tenant_id"`
		Workspace string `json:"workspace_id"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if !opaquePattern.MatchString(request) || d.Decode(&b) != nil {
		problem(w, 400, "invalid_request")
		return
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	defer tx.Rollback(context.Background())
	var client, uri, state, resource string
	var scope []string
	e = tx.QueryRow(r.Context(), `SELECT client_id,redirect_uri,state,scopes,resource FROM mcp_oauth_requests
 WHERE request_hash=$1 AND expires_at>now() AND code_hash IS NULL FOR UPDATE`, digest(request)).Scan(&client, &uri, &state, &scope, &resource)
	if e != nil {
		problem(w, 400, "invalid_request")
		return
	}
	if !b.Approve {
		_, e = tx.Exec(r.Context(), "DELETE FROM mcp_oauth_requests WHERE request_hash=$1", digest(request))
		if e != nil || tx.Commit(r.Context()) != nil {
			problem(w, 500, "server_error")
			return
		}
		s.redirectResult(w, r, uri, state, "error", "access_denied")
		return
	}
	if !uuidPattern.MatchString(b.Tenant) || !uuidPattern.MatchString(b.Workspace) {
		problem(w, 400, "invalid_request")
		return
	}
	for _, p := range scope {
		if s.access().CheckUser(r.Context(), user, b.Tenant, b.Workspace, p) != nil {
			problem(w, 403, "forbidden")
			return
		}
	}
	code, e := random()
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	var grant string
	e = tx.QueryRow(r.Context(), `INSERT INTO mcp_oauth_grants(client_id,user_id,tenant_id,workspace_id,scopes,resource,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,now()+interval '30 days') RETURNING id`, client, user, b.Tenant, b.Workspace, scope, resource).Scan(&grant)
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	_, e = tx.Exec(r.Context(), `UPDATE mcp_oauth_requests SET code_hash=$2,code_expires_at=now()+interval '2 minutes',grant_id=$3 WHERE request_hash=$1`, digest(request), digest(code), grant)
	if e != nil || tx.Commit(r.Context()) != nil {
		problem(w, 500, "server_error")
		return
	}
	s.redirectResult(w, r, uri, state, "code", code)
}
func (s *Service) connections(w http.ResponseWriter, r *http.Request) {
	user, e := s.Identity.User(r, false)
	if e != nil {
		problem(w, 401, "unauthorized")
		return
	}
	rows, e := s.DB.Query(r.Context(), `SELECT g.id,c.name,t.name,w.name,g.scopes,g.created_at,g.resource FROM mcp_oauth_grants g
 JOIN mcp_oauth_clients c ON c.id=g.client_id JOIN tenants t ON t.id=g.tenant_id JOIN workspaces w ON w.id=g.workspace_id
 WHERE g.user_id=$1 AND g.resource IN ($2,$3) AND g.revoked_at IS NULL AND g.expires_at>now() ORDER BY g.created_at DESC`, user, s.resource(), s.cliResource())
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, client, tenant, space, resource string
		var scope []string
		var created any
		if rows.Scan(&id, &client, &tenant, &space, &scope, &created, &resource) != nil {
			problem(w, 500, "server_error")
			return
		}
		out = append(out, map[string]any{"id": id, "client_name": client, "tenant_name": tenant, "workspace_name": space, "scopes": scope, "created_at": created, "resource": resource})
	}
	if rows.Err() != nil {
		problem(w, 500, "server_error")
		return
	}
	write(w, 200, out)
}
func (s *Service) disconnect(w http.ResponseWriter, r *http.Request) {
	user, e := s.Identity.User(r, true)
	id := r.PathValue("grant")
	if e != nil || !uuidPattern.MatchString(id) {
		problem(w, 403, "forbidden")
		return
	}
	tag, e := s.DB.Exec(r.Context(), "UPDATE mcp_oauth_grants SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND resource IN ($3,$4) AND revoked_at IS NULL", id, user, s.resource(), s.cliResource())
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	if tag.RowsAffected() != 1 {
		problem(w, 404, "not_found")
		return
	}
	w.WriteHeader(204)
}
