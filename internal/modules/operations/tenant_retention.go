package operations

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (s *Service) tenantActor(w http.ResponseWriter, r *http.Request, mutate bool) (string, bool) {
	if r.Header.Get("Authorization") != "" {
		http.Error(w, "forbidden", 403)
		return "", false
	}
	actor, err := s.Access.Identity.User(r, mutate)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return "", false
	}
	var role string
	if s.Access.System.QueryRow(r.Context(), "SELECT role FROM effective_tenant_memberships WHERE tenant_id=$1 AND user_id=$2", r.PathValue("tenant"), actor).Scan(&role) != nil || (role != "owner" && role != "admin") {
		http.Error(w, "forbidden", 403)
		return "", false
	}
	return actor, true
}

// The system lock serializes tenant policy changes with preview and execution
// in each workspace. Locks are always taken system first, workspace second.
func (s *Service) tenantLock(ctx context.Context, tenant string, shared bool) (pgx.Tx, error) {
	tx, err := s.Access.System.Begin(ctx)
	if err != nil {
		return nil, err
	}
	q := "SELECT pg_advisory_xact_lock(hashtextextended($1, 8473291))"
	if shared {
		q = "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 8473291))"
	}
	if _, err = tx.Exec(ctx, q, "retention:"+strings.ToLower(tenant)); err != nil {
		tx.Rollback(context.Background())
		return nil, err
	}
	return tx, nil
}
func tenantPolicy(ctx context.Context, tx pgx.Tx, tenant, cat string) (*int, int64, error) {
	var days *int
	var rev int64
	err := tx.QueryRow(ctx, "SELECT days,revision FROM tenant_retention_policies WHERE tenant_id=$1 AND category=$2", tenant, cat).Scan(&days, &rev)
	if err == pgx.ErrNoRows {
		return nil, 0, nil
	}
	return days, rev, err
}
func (s *Service) tenantPolicies(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.tenantActor(w, r, false); !ok {
		return
	}
	tx, err := s.tenantLock(r.Context(), r.PathValue("tenant"), true)
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	items := []policyEntry{}
	for _, cat := range []string{"message-content", "tracking"} {
		days, _, err := tenantPolicy(r.Context(), tx, r.PathValue("tenant"), cat)
		if err != nil {
			failed(w)
			return
		}
		items = append(items, policyEntry{Category: cat, Days: days})
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, map[string]any{"items": items})
}
func (s *Service) tenantPolicySet(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.tenantActor(w, r, true)
	if !ok {
		return
	}
	cat := r.PathValue("category")
	if !category(cat) {
		bad(w)
		return
	}
	var b struct {
		Days *int `json:"days"`
	}
	if !decode(w, r, &b) || (b.Days != nil && (*b.Days < 1 || *b.Days > 3650)) {
		bad(w)
		return
	}
	ctx := r.Context()
	tenant := r.PathValue("tenant")
	tx, err := s.tenantLock(ctx, tenant, false)
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	// Recheck the membership while holding the policy lock.
	var role string
	if tx.QueryRow(ctx, "SELECT role FROM effective_tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, actor).Scan(&role) != nil || (role != "owner" && role != "admin") {
		http.Error(w, "forbidden", 403)
		return
	}
	if _, err = tx.Exec(ctx, `INSERT INTO tenant_retention_policies(tenant_id,category,days) VALUES($1,$2,$3)
 ON CONFLICT(tenant_id,category) DO UPDATE SET days=excluded.days,revision=tenant_retention_policies.revision+1,updated_at=now()`, tenant, cat, b.Days); err != nil {
		failed(w)
		return
	}
	if _, err = tx.Exec(ctx, "INSERT INTO administrative_audit(action,resource_id,actor_id) VALUES('tenant-retention-policy-updated',$1,$2)", tenant, actor); err != nil || tx.Commit(ctx) != nil {
		failed(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, policyEntry{Category: cat, Days: b.Days})
}
