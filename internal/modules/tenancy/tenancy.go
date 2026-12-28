package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"net/http"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/Flenoq/flenoq-server/internal/platform/systemmail"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrDenied = errors.New("access denied")
var ErrCapacity = errors.New("workspace capacity exceeded")
var ErrNameConflict = errors.New("name already exists")

func nameConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" &&
		(pgErr.ConstraintName == "tenants_context_name_unique" || pgErr.ConstraintName == "workspaces_context_name_unique") {
		return ErrNameConflict
	}
	return err
}

type Service struct {
	db          *pgxpool.Pool
	identity    *identity.Service
	allowCreate bool
	systemMail  *systemmail.Service
}

func New(db *pgxpool.Pool, id *identity.Service, allowCreate bool) *Service {
	return &Service{db: db, identity: id, allowCreate: allowCreate}
}

func (s *Service) SetSystemMail(mail *systemmail.Service) { s.systemMail = mail }

func (s *Service) CreateTenant(ctx context.Context, user, name string) (string, error) {
	name = strings.TrimSpace(name)
	if !s.allowCreate || name == "" || len(name) > 200 {
		return "", ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(68423109)"); err != nil {
		return "", err
	}
	var initialized bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM tenants)").Scan(&initialized); err != nil {
		return "", err
	}
	if !initialized {
		return "", ErrDenied
	}
	var id string
	if err = tx.QueryRow(ctx, "INSERT INTO tenants(name) VALUES($1) RETURNING id", name).Scan(&id); err != nil {
		return "", nameConflict(err)
	}
	if _, err = tx.Exec(ctx, "INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner')", id, user); err != nil {
		return "", err
	}
	return id, tx.Commit(ctx)
}

func (s *Service) CreateWorkspace(ctx context.Context, user, tenant, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 200 {
		return "", ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var limit *int
	if err = tx.QueryRow(ctx, "SELECT workspace_limit FROM tenants WHERE id=$1 FOR UPDATE", tenant).Scan(&limit); err != nil {
		return "", ErrDenied
	}
	var role string
	if err = tx.QueryRow(ctx, "SELECT role FROM effective_tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user).Scan(&role); err != nil || (role != "owner" && role != "admin") {
		return "", ErrDenied
	}
	if limit != nil {
		var count int
		if err = tx.QueryRow(ctx, "SELECT count(*) FROM workspaces WHERE tenant_id=$1 AND state<>'disabled'", tenant).Scan(&count); err != nil {
			return "", err
		}
		if count >= *limit {
			return "", ErrCapacity
		}
	}
	var id string
	if err = tx.QueryRow(ctx, "INSERT INTO workspaces(tenant_id,name,created_by) VALUES($1,$2,$3) RETURNING id", tenant, name, user).Scan(&id); err != nil {
		return "", nameConflict(err)
	}
	if _, err = tx.Exec(ctx, "INSERT INTO workspace_jobs(workspace_id) VALUES($1)", id); err != nil {
		return "", err
	}
	return id, tx.Commit(ctx)
}

func (s *Service) AddMember(ctx context.Context, user, tenant, target, role string) error {
	if role != "admin" && role != "member" {
		return ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize membership changes with workspace creation and other role changes.
	var id string
	if err = tx.QueryRow(ctx, "SELECT id FROM tenants WHERE id=$1 FOR UPDATE", tenant).Scan(&id); err != nil {
		return ErrDenied
	}
	var actor string
	if err = tx.QueryRow(ctx, "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user).Scan(&actor); err != nil || (actor != "owner" && (actor != "admin" || role != "member")) {
		return ErrDenied
	}
	var existing string
	err = tx.QueryRow(ctx, "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, target).Scan(&existing)
	if err == nil {
		return ErrDenied
	}
	if _, err = tx.Exec(ctx, "INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,$3)", tenant, target, role); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /v1/tenants/{tenant}/members", s.listMembers)
	m.HandleFunc("POST /v1/tenants/{tenant}/local-users", s.createLocalUser)
	m.HandleFunc("GET /v1/tenants", s.listTenants)
	m.HandleFunc("GET /v1/tenants/{tenant}/workspaces", s.listWorkspaces)
	m.HandleFunc("PUT /v1/tenants/{tenant}/members/{user}", s.updateMember)
	m.HandleFunc("DELETE /v1/tenants/{tenant}/members/{user}", s.updateMember)
	m.HandleFunc("POST /v1/tenants/{tenant}/invitations", s.inviteHTTP)
	m.HandleFunc("POST /v1/invitations/accept", s.acceptHTTP)
	m.HandleFunc("POST /v1/tenants/{tenant}/workspaces/{workspace}/delete", s.requestDeletion)
	m.HandleFunc("POST /v1/tenants/{tenant}/workspaces/{workspace}/members", s.workspaceMember)
	m.HandleFunc("POST /v1/tenants/{tenant}/workspaces/{workspace}/disable", s.disable)
	m.HandleFunc("POST /v1/tenants", func(w http.ResponseWriter, r *http.Request) { s.create(w, r, false) })
	m.HandleFunc("POST /v1/tenants/{tenant}/workspaces", func(w http.ResponseWriter, r *http.Request) { s.create(w, r, true) })
	m.HandleFunc("POST /v1/tenants/{tenant}/members", s.member)
}

func (s *Service) createLocalUser(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	var b struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || (b.Role != "admin" && b.Role != "member") {
		http.Error(w, "invalid request", 400)
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		respondError(w, err)
		return
	}
	defer tx.Rollback(r.Context())
	tenant := r.PathValue("tenant")
	var role string
	if err = tx.QueryRow(r.Context(), "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2 FOR SHARE", tenant, user).Scan(&role); err != nil || role != "owner" {
		respondError(w, ErrDenied)
		return
	}
	target, err := identity.CreateLocalUser(r.Context(), tx, b.Email, b.Password)
	if err != nil {
		http.Error(w, "cannot create local user", 400)
		return
	}
	if _, err = tx.Exec(r.Context(), "INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,$3)", tenant, target, b.Role); err != nil {
		respondError(w, err)
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		respondError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(201)
	_ = json.NewEncoder(w).Encode(map[string]string{"id": target})
}
func (s *Service) create(w http.ResponseWriter, r *http.Request, workspace bool) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	var id string
	if workspace {
		id, err = s.CreateWorkspace(r.Context(), user, r.PathValue("tenant"), body.Name)
	} else {
		id, err = s.CreateTenant(r.Context(), user, body.Name)
	}
	if err != nil {
		respondError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(201)
	_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
}
func (s *Service) member(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	var b struct {
		User string `json:"user_id"`
		Role string `json:"role"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	if err = s.AddMember(r.Context(), user, r.PathValue("tenant"), b.User, b.Role); err != nil {
		respondError(w, err)
		return
	}
	w.WriteHeader(204)
}
func respondError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDenied):
		http.Error(w, "forbidden", 403)
	case errors.Is(err, ErrCapacity):
		http.Error(w, "capacity exceeded", 409)
	case errors.Is(err, ErrNameConflict):
		http.Error(w, "name already exists", 409)
	default:
		http.Error(w, "operation failed", 500)
	}
}

func (s *Service) SetWorkspaceMember(ctx context.Context, user, tenant, ws, target, role string) error {
	if role != "admin" && role != "editor" && role != "viewer" {
		return ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var actor string
	err = tx.QueryRow(ctx, `SELECT m.role FROM workspace_memberships m JOIN workspaces w
 ON w.id=m.workspace_id AND w.tenant_id=m.tenant_id WHERE m.tenant_id=$1 AND m.workspace_id=$2
 AND m.user_id=$3 AND w.state='active' FOR UPDATE OF w`, tenant, ws, user).Scan(&actor)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && actor != "owner") {
		// Tenant owners may administer any workspace in their own tenant.
		var tenantRole string
		if e := tx.QueryRow(ctx, `SELECT m.role FROM tenant_memberships m JOIN workspaces w ON w.tenant_id=m.tenant_id
 WHERE m.tenant_id=$1 AND w.id=$2 AND m.user_id=$3 AND m.role='owner' AND w.state='active'
 FOR UPDATE OF w`, tenant, ws, user).Scan(&tenantRole); e == nil {
			actor, err = tenantRole, nil
		}
	}
	if err != nil || (actor != "owner" && (actor != "admin" || role == "admin")) || target == user {
		return ErrDenied
	}
	var previous string
	err = tx.QueryRow(ctx, "SELECT role FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2", ws, target).Scan(&previous)
	if err == nil && (previous == "owner" || (actor == "admin" && previous == "admin")) {
		return ErrDenied
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var member bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2)", tenant, target).Scan(&member); err != nil || !member {
		return ErrDenied
	}
	_, err = tx.Exec(ctx, `INSERT INTO workspace_memberships(tenant_id,workspace_id,user_id,role) VALUES($1,$2,$3,$4)
 ON CONFLICT(workspace_id,user_id) DO UPDATE SET role=EXCLUDED.role`, tenant, ws, target, role)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) DisableWorkspace(ctx context.Context, user, tenant, ws string) error {
	tag, err := s.db.Exec(ctx, `UPDATE workspaces w SET state='disabled' WHERE tenant_id=$1 AND id=$2 AND state='active'
 AND EXISTS(SELECT 1 FROM workspace_memberships m WHERE m.workspace_id=w.id AND m.tenant_id=w.tenant_id
 AND m.user_id=$3 AND m.role='owner')`, tenant, ws, user)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrDenied
	}
	return nil
}

func (s *Service) workspaceMember(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	var b struct {
		User string `json:"user_id"`
		Role string `json:"role"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	if err = s.SetWorkspaceMember(r.Context(), user, r.PathValue("tenant"), r.PathValue("workspace"), b.User, b.Role); err != nil {
		respondError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) disable(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	if err = s.DisableWorkspace(r.Context(), user, r.PathValue("tenant"), r.PathValue("workspace")); err != nil {
		respondError(w, err)
		return
	}
	w.WriteHeader(204)
}
