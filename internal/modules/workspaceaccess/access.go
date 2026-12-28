package workspaceaccess

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrDenied = errors.New("access denied")

type Service struct {
	mu          sync.Mutex
	pools       map[string]*entry
	System      *pgxpool.Pool
	Identity    *identity.Service
	Vault       *secrets.Vault
	Base        *pgx.ConnConfig
	CLIResource string
}

func ExtraPermission(p string) bool {
	switch p {
	case "integrations:manage", "automations:reply", "assets:read", "assets:write", "webhooks:read", "webhooks:manage", "automations:read", "automations:write", "analytics:read", "analytics:write":
		return true
	}
	return false
}
func RoleAllows(role, permission string) bool {
	switch role {
	case "owner", "admin":
		return true
	case "editor":
		if permission == "assets:read" || permission == "assets:write" || permission == "automations:read" || permission == "automations:write" || permission == "analytics:read" || permission == "webhooks:read" {
			return true
		}
		return permission == "campaigns:read" || permission == "campaigns:write" || permission == "providers:read" || permission == "messages:send" || permission == "messages:read" || permission == "templates:write" || permission == "templates:read" || permission == "contacts:read" || permission == "contacts:write" || permission == "lists:read" || permission == "lists:write" || permission == "events:read" || permission == "events:write" || permission == "segments:read" || permission == "segments:write"
	case "viewer":
		if permission == "assets:read" || permission == "automations:read" || permission == "analytics:read" || permission == "webhooks:read" {
			return true
		}
		return permission == "campaigns:read" || permission == "providers:read" || permission == "tracking:read" || permission == "messages:read" || permission == "templates:read" || permission == "contacts:read" || permission == "lists:read" || permission == "events:read" || permission == "segments:read"
	}
	return false
}

// delegatedKey is private: only trusted in-process adapters can attach a principal.
type delegatedKey struct{}
type delegatedPrincipal struct {
	user, tenant, workspace string
	allows                  func(string) bool
}

// WithDelegatedPrincipal is for already authenticated in-process MCP adapters.
// Never construct this from unverified HTTP input.
func WithDelegatedPrincipal(ctx context.Context, user, tenant, workspace string, allows func(string) bool) context.Context {
	return context.WithValue(ctx, delegatedKey{}, delegatedPrincipal{user, tenant, workspace, allows})
}

// DelegatedActor exposes the already authenticated in-process actor for audit.
func DelegatedActor(ctx context.Context, tenant, workspace string) (string, bool) {
	p, ok := ctx.Value(delegatedKey{}).(delegatedPrincipal)
	return p.user, ok && p.user != "" && p.tenant == tenant && p.workspace == workspace && p.allows != nil
}

func (s *Service) Authorize(r *http.Request, tenant, workspace, permission string, mutate bool) error {
	if p, ok := r.Context().Value(delegatedKey{}).(delegatedPrincipal); ok {
		if p.tenant != tenant || p.workspace != workspace || p.allows == nil || !p.allows(permission) {
			return ErrDenied
		}
		return s.CheckUser(r.Context(), p.user, tenant, workspace, permission)
	}

	if tenant == "" || workspace == "" || permission == "" {
		return ErrDenied
	}
	var ok bool
	if auth := r.Header.Get("Authorization"); len(auth) > 7 && auth[:7] == "Bearer " {
		hash := sha256.Sum256([]byte(auth[7:]))
		err := s.System.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM workspace_api_keys k JOIN workspaces w
   ON w.id=k.workspace_id AND w.tenant_id=k.tenant_id WHERE k.tenant_id=$1 AND k.workspace_id=$2
   AND k.secret_hash=$3 AND k.revoked_at IS NULL AND w.state='active' AND $4=ANY(k.permissions))`, tenant, workspace, hash[:], permission).Scan(&ok)
		if err == nil && ok {
			return nil
		}
		// Delegated CLI tokens are audience-bound and never treated as API keys.
		if s.CLIResource == "" {
			return ErrDenied
		}
		var user string
		err = s.System.QueryRow(r.Context(), `SELECT g.user_id FROM mcp_oauth_tokens t JOIN mcp_oauth_grants g ON g.id=t.grant_id
		 WHERE t.access_hash=$1 AND t.used_at IS NULL AND t.access_expires_at>now() AND g.expires_at>now()
		 AND g.revoked_at IS NULL AND g.resource=$2 AND g.tenant_id=$3 AND g.workspace_id=$4 AND $5=ANY(g.scopes)`,
			hash[:], s.CLIResource, tenant, workspace, permission).Scan(&user)
		if err != nil {
			return ErrDenied
		}
		return s.CheckUser(r.Context(), user, tenant, workspace, permission)
	}
	if s.Identity == nil {
		return ErrDenied
	}
	user, err := s.Identity.User(r, mutate)
	if err != nil {
		return ErrDenied
	}
	return s.CheckUser(r.Context(), user, tenant, workspace, permission)
}

// CheckUser revalidates effective memberships on every delegated or session request.
func (s *Service) CheckUser(ctx context.Context, user, tenant, workspace, permission string) error {
	if user == "" || tenant == "" || workspace == "" || permission == "" {
		return ErrDenied
	}
	var role string
	err := s.System.QueryRow(ctx, `SELECT CASE
 WHEN t.role='owner' THEN 'owner'
 WHEN t.role='admin' AND (m.role IS NULL OR m.role<>'owner') THEN 'admin'
 ELSE m.role END
 FROM workspaces w
 LEFT JOIN effective_workspace_memberships m ON m.workspace_id=w.id AND m.tenant_id=w.tenant_id AND m.user_id=$3
 LEFT JOIN effective_tenant_memberships t ON t.tenant_id=w.tenant_id AND t.user_id=$3
 WHERE w.tenant_id=$1 AND w.id=$2 AND w.state='active'`, tenant, workspace, user).Scan(&role)
	if err != nil || !RoleAllows(role, permission) {
		return ErrDenied
	}
	return nil
}

// open resolves an already-authorized workspace.
func (s *Service) open(ctx context.Context, tenant, workspace string) (*pgxpool.Pool, error) {
	var blob []byte
	var name string
	err := s.System.QueryRow(ctx, "SELECT secret_ref,database_name FROM workspaces WHERE tenant_id=$1 AND id=$2 AND state='active'", tenant, workspace).Scan(&blob, &name)
	if err != nil {
		return nil, ErrDenied
	}
	raw, err := s.Vault.Open(blob, "workspace-db:"+workspace)
	if err != nil {
		return nil, ErrDenied
	}
	var cred struct{ Database, User, Password string }
	if json.Unmarshal(raw, &cred) != nil || cred.Database != name || cred.User == "" || cred.Password == "" {
		return nil, ErrDenied
	}
	cfg, err := pgxpool.ParseConfig(s.Base.ConnString())
	if err != nil {
		return nil, ErrDenied
	}
	cfg.ConnConfig.Database = cred.Database
	cfg.ConnConfig.User = cred.User
	cfg.ConnConfig.Password = cred.Password
	cfg.MaxConns = 4
	cfg.MinConns = 0
	cfg.MaxConnIdleTime = time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, ErrDenied
	}
	if err = database.Check(ctx, pool, "workspace"); err != nil {
		pool.Close()
		return nil, ErrDenied
	}
	return pool, nil
}

type entry struct {
	fingerprint [32]byte
	retired     bool
	pool        *pgxpool.Pool
	refs        int
	used        time.Time
}

// Acquire authorizes before resolving credentials; release must always be called.
func (s *Service) Acquire(r *http.Request, tenant, workspace, permission string, mutate bool) (*pgxpool.Pool, func(), error) {
	if err := s.Authorize(r, tenant, workspace, permission, mutate); err != nil {
		return nil, nil, err
	}
	return s.acquire(r.Context(), tenant, workspace)
}

// AcquireForUser is for trusted in-process delegates after validating their grant.
// It never accepts a user identity from an HTTP header.
func (s *Service) AcquireForUser(ctx context.Context, user, tenant, workspace, permission string) (*pgxpool.Pool, func(), error) {
	if err := s.CheckUser(ctx, user, tenant, workspace, permission); err != nil {
		return nil, nil, err
	}
	return s.acquire(ctx, tenant, workspace)
}

func (s *Service) acquire(ctx context.Context, tenant, workspace string) (*pgxpool.Pool, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pools == nil {
		s.pools = make(map[string]*entry)
	}
	now := time.Now()
	for k, e := range s.pools {
		if e.refs == 0 && now.Sub(e.used) > time.Minute {
			e.pool.Close()
			delete(s.pools, k)
		}
	}
	var secret []byte
	if err := s.System.QueryRow(ctx, "SELECT secret_ref FROM workspaces WHERE tenant_id=$1 AND id=$2 AND state='active'", tenant, workspace).Scan(&secret); err != nil {
		return nil, nil, ErrDenied
	}
	fingerprint := sha256.Sum256(secret)
	key := tenant + ":" + workspace
	e := s.pools[key]
	if e != nil && e.fingerprint != fingerprint {
		e.retired = true
		if e.refs == 0 {
			e.pool.Close()
		}
		delete(s.pools, key)
		e = nil
	}
	if e == nil {
		if len(s.pools) >= 32 {
			var oldest string
			var oldestTime time.Time
			for k, v := range s.pools {
				if v.refs == 0 && (oldest == "" || v.used.Before(oldestTime)) {
					oldest = k
					oldestTime = v.used
				}
			}
			if oldest == "" {
				return nil, nil, errors.New("workspace connection budget exhausted")
			}
			s.pools[oldest].pool.Close()
			delete(s.pools, oldest)
		}
		pool, err := s.open(ctx, tenant, workspace)
		if err != nil {
			return nil, nil, err
		}
		e = &entry{pool: pool, fingerprint: fingerprint}
		s.pools[key] = e
	}
	e.refs++
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			e.refs--
			if e.refs == 0 && e.retired {
				e.pool.Close()
			}
			e.used = time.Now()
		})
	}
	return e.pool, release, nil
}

func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.pools {
		e.pool.Close()
		delete(s.pools, k)
	}
}

// AcquirePublicWorkspace resolves only an active workspace from the system
// registry. It is for narrowly scoped public subscription handlers, never CRUD.
func (s *Service) AcquirePublicWorkspace(ctx context.Context, workspace string) (*pgxpool.Pool, func(), error) {
	var tenant string
	if err := s.System.QueryRow(ctx, "SELECT tenant_id FROM workspaces WHERE id::text=$1 AND state='active'", workspace).Scan(&tenant); err != nil {
		return nil, nil, ErrDenied
	}
	return s.acquire(ctx, tenant, workspace)
}
