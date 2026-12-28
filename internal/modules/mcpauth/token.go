package mcpauth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

type Principal struct {
	Grant, User, Tenant, Workspace string
	Scopes                         []string
}

func (p Principal) Allows(permission string) bool {
	for _, s := range p.Scopes {
		if s == permission {
			return true
		}
	}
	return false
}
func form(w http.ResponseWriter, r *http.Request) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.URL.RawQuery != "" {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	return r.ParseForm() == nil
}
func (s *Service) token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Pragma", "no-cache")
	if !form(w, r) || r.Header.Get("Authorization") != "" {
		problem(w, 400, "invalid_request")
		return
	}
	client := r.PostForm.Get("client_id")
	resource := r.PostForm.Get("resource")
	if !opaquePattern.MatchString(client) || !s.validResource(resource) {
		problem(w, 400, "invalid_target")
		return
	}
	kind := r.PostForm.Get("grant_type")
	if kind != "authorization_code" && kind != "refresh_token" {
		problem(w, 400, "unsupported_grant_type")
		return
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	defer tx.Rollback(context.Background())
	var grant string
	if kind == "authorization_code" {
		code, verifier, uri := r.PostForm.Get("code"), r.PostForm.Get("code_verifier"), r.PostForm.Get("redirect_uri")
		if !opaquePattern.MatchString(code) || !verifierPattern.MatchString(verifier) {
			problem(w, 400, "invalid_grant")
			return
		}
		var challenge string
		e = tx.QueryRow(r.Context(), `SELECT grant_id,challenge FROM mcp_oauth_requests WHERE code_hash=$1
   AND client_id=$2 AND redirect_uri=$3 AND resource=$4 AND code_expires_at>now() AND consumed_at IS NULL FOR UPDATE`,
			digest(code), client, uri, resource).Scan(&grant, &challenge)
		actual := base64.RawURLEncoding.EncodeToString(digest(verifier))
		if e != nil || subtle.ConstantTimeCompare([]byte(actual), []byte(challenge)) != 1 {
			problem(w, 400, "invalid_grant")
			return
		}
		_, e = tx.Exec(r.Context(), "UPDATE mcp_oauth_requests SET consumed_at=now() WHERE code_hash=$1", digest(code))
	} else {
		refresh := r.PostForm.Get("refresh_token")
		if !opaquePattern.MatchString(refresh) || r.PostForm.Get("scope") != "" {
			problem(w, 400, "invalid_grant")
			return
		}
		var used *time.Time
		e = tx.QueryRow(r.Context(), `SELECT t.grant_id,t.used_at FROM mcp_oauth_tokens t JOIN mcp_oauth_grants g ON g.id=t.grant_id
    WHERE t.refresh_hash=$1 AND g.client_id=$2 AND g.resource=$3 AND t.refresh_expires_at>now() FOR UPDATE OF t,g`, digest(refresh), client, resource).Scan(&grant, &used)
		if e != nil {
			problem(w, 400, "invalid_grant")
			return
		}
		if used != nil {
			_, e = tx.Exec(r.Context(), "UPDATE mcp_oauth_grants SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1", grant)
			if e != nil || tx.Commit(r.Context()) != nil {
				problem(w, 500, "server_error")
				return
			}
			problem(w, 400, "invalid_grant")
			return
		}
		_, e = tx.Exec(r.Context(), "UPDATE mcp_oauth_tokens SET used_at=now() WHERE refresh_hash=$1", digest(refresh))
	}
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	var scope []string
	e = tx.QueryRow(r.Context(), `SELECT scopes FROM mcp_oauth_grants WHERE id=$1 AND client_id=$2
  AND resource=$3 AND revoked_at IS NULL AND expires_at>now() FOR UPDATE`, grant, client, resource).Scan(&scope)
	if e != nil {
		problem(w, 400, "invalid_grant")
		return
	}
	access, e := random()
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	refresh, e := random()
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	var expiresIn int
	e = tx.QueryRow(r.Context(), `INSERT INTO mcp_oauth_tokens(access_hash,refresh_hash,grant_id,access_expires_at,refresh_expires_at)
 SELECT $1,$2,id,LEAST(expires_at,now()+interval '15 minutes'),expires_at FROM mcp_oauth_grants WHERE id=$3
 RETURNING floor(extract(epoch FROM access_expires_at-now()))::integer`, digest(access), digest(refresh), grant).Scan(&expiresIn)
	if e != nil || tx.Commit(r.Context()) != nil {
		problem(w, 500, "server_error")
		return
	}
	out := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": expiresIn, "refresh_token": refresh, "scope": strings.Join(scope, " ")}
	if resource == s.cliResource() {
		var tenant, workspace string
		if e = s.DB.QueryRow(r.Context(), "SELECT tenant_id,workspace_id FROM mcp_oauth_grants WHERE id=$1", grant).Scan(&tenant, &workspace); e != nil {
			problem(w, 500, "server_error")
			return
		}
		out["tenant_id"], out["workspace_id"] = tenant, workspace
	}
	write(w, 200, out)
}
func (s *Service) revoke(w http.ResponseWriter, r *http.Request) {
	if !form(w, r) || r.Header.Get("Authorization") != "" {
		problem(w, 400, "invalid_request")
		return
	}
	client, token := r.PostForm.Get("client_id"), r.PostForm.Get("token")
	resource := r.PostForm.Get("resource")
	if resource == "" {
		resource = s.resource()
	}
	if s.validResource(resource) && opaquePattern.MatchString(client) && opaquePattern.MatchString(token) {
		_, e := s.DB.Exec(r.Context(), `UPDATE mcp_oauth_grants SET revoked_at=COALESCE(revoked_at,now()) WHERE client_id=$1
   AND resource=$3 AND id IN (SELECT grant_id FROM mcp_oauth_tokens WHERE access_hash=$2 OR refresh_hash=$2)`, client, digest(token), resource)
		if e != nil {
			problem(w, 500, "server_error")
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
}
func (s *Service) Authenticate(r *http.Request) (Principal, bool) {
	var p Principal
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || !opaquePattern.MatchString(strings.TrimPrefix(auth, "Bearer ")) {
		return p, false
	}
	e := s.DB.QueryRow(r.Context(), `SELECT g.id,g.user_id,g.tenant_id,g.workspace_id,g.scopes FROM mcp_oauth_tokens t
 JOIN mcp_oauth_grants g ON g.id=t.grant_id WHERE t.access_hash=$1 AND t.used_at IS NULL
 AND t.access_expires_at>now() AND g.expires_at>now() AND g.revoked_at IS NULL AND g.resource=$2`, digest(strings.TrimPrefix(auth, "Bearer ")), s.resource()).Scan(&p.Grant, &p.User, &p.Tenant, &p.Workspace, &p.Scopes)
	return p, e == nil
}
func (s *Service) Challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+s.Origin+`/.well-known/oauth-protected-resource/mcp", scope="messages:read"`)
	problem(w, 401, "unauthorized")
}
