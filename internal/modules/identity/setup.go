package identity

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

const setupCookie = "__Host-flenoq-setup"

// Setup sessions can only create the first local owner, never access tenant data.
func (s *Service) setupOptions(w http.ResponseWriter, r *http.Request) {
	var owner, tenant *string
	var completed, hasTenants bool
	err := s.db.QueryRow(r.Context(), `SELECT owner_user_id::text,initial_tenant_id::text,
 completed_at IS NOT NULL,EXISTS(SELECT 1 FROM tenants)
 FROM installation_bootstrap WHERE singleton`).Scan(&owner, &tenant, &completed, &hasTenants)
	stage := "complete"
	var tenantID string
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "unavailable", 503)
		return
	}
	if err == nil && !completed {
		if owner == nil && !hasTenants {
			stage = "token"
			if c, e := r.Cookie(setupCookie); e == nil {
				var valid bool
				if e = s.db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM bootstrap_sessions WHERE token_hash=$1 AND expires_at>now())", hash(c.Value)).Scan(&valid); e == nil && valid {
					stage = "owner"
				}
			}
		} else if owner != nil {
			if user, e := s.User(r, false); e == nil && user == *owner {
				stage = "tenant"
				if tenant != nil {
					stage, tenantID = "workspace", *tenant
				}
			}
		}
	}
	writeJSON(w, map[string]any{"bootstrap_required": stage != "complete", "oidc": s.verifier != nil,
		"setup_stage": stage, "setup_tenant_id": tenantID})
}

func (s *Service) setupToken(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Token string `json:"token"`
	}
	if !s.sameOrigin(r) || !decodeBody(w, r, &b) {
		fail(w)
		return
	}
	if !s.attempt(r.Context(), "bootstrap-token", 100) {
		http.Error(w, "try again later", 429)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(68423109)"); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	var expected []byte
	err = tx.QueryRow(ctx, `SELECT token_hash FROM installation_bootstrap WHERE singleton
 AND consumed_at IS NULL AND owner_user_id IS NULL AND NOT EXISTS(SELECT 1 FROM tenants) FOR UPDATE`).Scan(&expected)
	if err != nil || subtle.ConstantTimeCompare(hash(strings.TrimSpace(b.Token)), expected) != 1 {
		fail(w)
		return
	}
	session, err := random()
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if _, err = tx.Exec(ctx, "DELETE FROM bootstrap_sessions WHERE expires_at<=now()"); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if _, err = tx.Exec(ctx, "INSERT INTO bootstrap_sessions(token_hash,expires_at) VALUES($1,now()+interval '15 minutes')", hash(session)); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	cookie(w, setupCookie, session, 900, true)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) setupOwner(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(setupCookie)
	var b struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err != nil || !s.sameOrigin(r) || !decodeBody(w, r, &b) {
		fail(w)
		return
	}
	if normalizedEmail(b.Email) == "" || !validPassword(b.Password) {
		http.Error(w, "invalid credentials", 400)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(68423109)"); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	var valid bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM bootstrap_sessions WHERE token_hash=$1 AND expires_at>now())
 AND EXISTS(SELECT 1 FROM installation_bootstrap WHERE singleton AND consumed_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM tenants)`, hash(c.Value)).Scan(&valid)
	if err != nil || !valid {
		fail(w)
		return
	}
	user, err := CreateLocalUser(ctx, tx, b.Email, b.Password)
	if err != nil {
		http.Error(w, "cannot create owner", 400)
		return
	}
	if _, err = tx.Exec(ctx, "UPDATE installation_bootstrap SET owner_user_id=$1,consumed_at=now(),token_sealed=$2 WHERE singleton", user, []byte{}); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if _, err = tx.Exec(ctx, "DELETE FROM bootstrap_sessions"); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	cookie(w, setupCookie, "", -1, true)
	s.issueSession(w, r, user)
}

func (s *Service) setupTenant(w http.ResponseWriter, r *http.Request) {
	user, err := s.User(r, true)
	var b struct {
		Name string `json:"name"`
	}
	if err != nil || !s.sameOrigin(r) || !decodeBody(w, r, &b) {
		fail(w)
		return
	}
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 200 {
		http.Error(w, "invalid tenant name", 400)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	defer tx.Rollback(ctx)
	var owner, tenant *string
	err = tx.QueryRow(ctx, "SELECT owner_user_id::text,initial_tenant_id::text FROM installation_bootstrap WHERE singleton FOR UPDATE").Scan(&owner, &tenant)
	if err != nil || owner == nil || *owner != user {
		fail(w)
		return
	}
	if tenant != nil {
		writeJSON(w, map[string]string{"id": *tenant})
		return
	}
	var id string
	if err = tx.QueryRow(ctx, "INSERT INTO tenants(name) VALUES($1) RETURNING id", b.Name).Scan(&id); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if _, err = tx.Exec(ctx, "INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner')", id, user); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if _, err = tx.Exec(ctx, "UPDATE installation_bootstrap SET initial_tenant_id=$1 WHERE singleton", id); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	writeJSON(w, map[string]string{"id": id})
}

func (s *Service) setupFinish(w http.ResponseWriter, r *http.Request) {
	user, err := s.User(r, true)
	var b struct {
		Workspace string `json:"workspace"`
	}
	if err != nil || !s.sameOrigin(r) || !decodeBody(w, r, &b) {
		fail(w)
		return
	}
	b.Workspace = strings.TrimSpace(b.Workspace)
	if len(b.Workspace) > 200 {
		http.Error(w, "invalid workspace name", 400)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	defer tx.Rollback(ctx)
	var owner, tenant *string
	var complete bool
	err = tx.QueryRow(ctx, `SELECT owner_user_id::text,initial_tenant_id::text,completed_at IS NOT NULL
 FROM installation_bootstrap WHERE singleton FOR UPDATE`).Scan(&owner, &tenant, &complete)
	if err != nil || owner == nil || *owner != user || tenant == nil {
		fail(w)
		return
	}
	if complete {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if b.Workspace != "" {
		var workspace string
		if err = tx.QueryRow(ctx, "INSERT INTO workspaces(tenant_id,name,created_by) VALUES($1,$2,$3) RETURNING id", *tenant, b.Workspace, user).Scan(&workspace); err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		if _, err = tx.Exec(ctx, "INSERT INTO workspace_jobs(workspace_id) VALUES($1)", workspace); err != nil {
			http.Error(w, "unavailable", 503)
			return
		}
	}
	if _, err = tx.Exec(ctx, "UPDATE installation_bootstrap SET completed_at=now() WHERE singleton"); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
