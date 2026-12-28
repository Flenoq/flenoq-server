package workspaceaccess

import (
	"crypto/sha256"
	"net/http"
)

// HumanActor accepts a browser session or a CLI OAuth grant, never a technical
// API key. The caller must also Acquire the requested workspace permission.
func (s *Service) HumanActor(r *http.Request, tenant, workspace, permission string, mutate bool) (string, error) {
	auth := r.Header.Get("Authorization")
	if auth != "" {
		if len(auth) <= 7 || auth[:7] != "Bearer " || s.CLIResource == "" {
			return "", ErrDenied
		}
		h := sha256.Sum256([]byte(auth[7:]))
		var user string
		err := s.System.QueryRow(r.Context(), `SELECT g.user_id FROM mcp_oauth_tokens t JOIN mcp_oauth_grants g ON g.id=t.grant_id
   WHERE t.access_hash=$1 AND t.used_at IS NULL AND t.access_expires_at>now() AND g.expires_at>now()
   AND g.revoked_at IS NULL AND g.resource=$2 AND g.tenant_id=$3 AND g.workspace_id=$4 AND $5=ANY(g.scopes)`,
			h[:], s.CLIResource, tenant, workspace, permission).Scan(&user)
		if err != nil || s.CheckUser(r.Context(), user, tenant, workspace, permission) != nil {
			return "", ErrDenied
		}
		return user, nil
	}
	if s.Identity == nil {
		return "", ErrDenied
	}
	user, e := s.Identity.User(r, mutate)
	if e != nil || s.CheckUser(r.Context(), user, tenant, workspace, permission) != nil {
		return "", ErrDenied
	}
	return user, nil
}
