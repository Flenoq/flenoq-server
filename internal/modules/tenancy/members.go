package tenancy

import (
	"encoding/json"
	"net/http"
)

// Internal membership administration is restricted to the tenant owner.
func (s *Service) listMembers(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, false)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	tenant := r.PathValue("tenant")
	var role string
	if err = s.db.QueryRow(r.Context(), "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user).Scan(&role); err != nil || role != "owner" {
		respondError(w, ErrDenied)
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT m.user_id,m.role,COALESCE(c.email,'') FROM tenant_memberships m
 LEFT JOIN local_credentials c ON c.user_id=m.user_id WHERE m.tenant_id=$1 ORDER BY m.role,m.user_id`, tenant)
	if err != nil {
		respondError(w, err)
		return
	}
	defer rows.Close()
	type member struct {
		ID    string `json:"id"`
		Role  string `json:"role"`
		Email string `json:"email"`
	}
	result := []member{}
	for rows.Next() {
		var m member
		if err = rows.Scan(&m.ID, &m.Role, &m.Email); err != nil {
			respondError(w, err)
			return
		}
		result = append(result, m)
	}
	if err = rows.Err(); err != nil {
		respondError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}
