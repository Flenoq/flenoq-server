package identity

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/coreos/go-oidc/v3/oidc"
)

type roleMapping struct {
	ExternalRole string `json:"external_role"`
	TenantID     string `json:"tenant_id"`
	WorkspaceID  string `json:"workspace_id,omitempty"`
	Role         string `json:"role"`
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (s *Service) SetRoleMappings(claim, raw string) error {
	if raw == "" {
		return nil
	}
	var mappings []roleMapping
	if claim == "" || json.Unmarshal([]byte(raw), &mappings) != nil {
		return errors.New("invalid OIDC role mappings")
	}
	seen := map[string]bool{}
	for _, m := range mappings {
		valid := m.ExternalRole != "" && uuidPattern.MatchString(m.TenantID)
		if m.WorkspaceID == "" {
			valid = valid && (m.Role == "admin" || m.Role == "member")
		} else {
			valid = valid && uuidPattern.MatchString(m.WorkspaceID) && (m.Role == "admin" || m.Role == "editor" || m.Role == "viewer")
		}
		key := m.ExternalRole + ":" + m.TenantID + ":" + m.WorkspaceID
		if !valid || seen[key] {
			return errors.New("invalid or duplicate OIDC role mapping")
		}
		seen[key] = true
	}
	s.roleClaim, s.mappings = claim, mappings
	return nil
}

// Grants are scoped by operator configuration, never by IDs supplied in claims.
func (s *Service) syncRoles(ctx context.Context, id *oidc.IDToken, user string) error {
	var claims map[string]json.RawMessage
	if err := id.Claims(&claims); err != nil {
		return err
	}
	var roles []string
	if raw, ok := claims[s.roleClaim]; ok && len(s.mappings) > 0 {
		if err := json.Unmarshal(raw, &roles); err != nil {
			return errors.New("invalid roles claim")
		}
	}
	set := map[string]bool{}
	for _, role := range roles {
		set[role] = true
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize refreshes for this user and issuer across replicas.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,68423111))", user+":"+id.Issuer); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM oidc_role_grants WHERE user_id=$1 AND issuer=$2", user, id.Issuer); err != nil {
		return err
	}
	inserted := map[string]bool{}
	for _, m := range s.mappings {
		if !set[m.ExternalRole] {
			continue
		}
		key := m.TenantID + ":" + m.WorkspaceID
		if inserted[key] {
			return errors.New("multiple OIDC roles for the same scope")
		}
		inserted[key] = true
		var workspace any
		if m.WorkspaceID != "" {
			workspace = m.WorkspaceID
		}
		if _, err = tx.Exec(ctx, `INSERT INTO oidc_role_grants(user_id,issuer,tenant_id,workspace_id,role,expires_at)
 VALUES($1,$2,$3,$4,$5,now()+interval '8 hours')`, user, id.Issuer, m.TenantID, workspace, m.Role); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
