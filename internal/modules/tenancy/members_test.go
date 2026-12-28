package tenancy

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Uses a disposable database; never point TEST_DATABASE_URL at production.
func TestTenantOwnerWorkspaceRolesPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	var uuid string
	if err = admin.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&uuid); err != nil {
		t.Fatal(err)
	}
	name := "test_members_" + strings.ReplaceAll(uuid, "-", "")
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = name
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = database.Migrate(ctx, conn, "system"); err != nil {
		t.Fatal(err)
	}
	conn.Close(ctx)
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := pool.Exec(ctx, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	var owner, member, tenant, other, ws string
	for _, x := range []struct {
		subject string
		id      *string
	}{{"owner", &owner}, {"member", &member}} {
		if err = pool.QueryRow(ctx, "INSERT INTO users(issuer,subject) VALUES('test',$1) RETURNING id", x.subject).Scan(x.id); err != nil {
			t.Fatal(err)
		}
	}
	if err = pool.QueryRow(ctx, "INSERT INTO tenants(name) VALUES('a') RETURNING id").Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	if err = pool.QueryRow(ctx, "INSERT INTO tenants(name) VALUES('b') RETURNING id").Scan(&other); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner'),($1,$3,'member')", tenant, owner, member)
	if err = pool.QueryRow(ctx, "INSERT INTO workspaces(tenant_id,name,created_by,state) VALUES($1,'w',$2,'active') RETURNING id", tenant, owner).Scan(&ws); err != nil {
		t.Fatal(err)
	}
	svc := New(pool, identity.NewLocal(pool, nil, "https://example.test"), false)
	if _, err = svc.CreateWorkspace(ctx, owner, tenant, " W "); err != ErrNameConflict {
		t.Fatalf("duplicate workspace: expected conflict, got %v", err)
	}
	creator := New(pool, identity.NewLocal(pool, nil, "https://example.test"), true)
	if _, err = creator.CreateTenant(ctx, owner, " A "); err != ErrNameConflict {
		t.Fatalf("duplicate tenant: expected conflict, got %v", err)
	}
	if _, err = svc.CreateWorkspace(ctx, member, tenant, " W "); err != ErrDenied {
		t.Fatalf("unauthorized duplicate disclosed: %v", err)
	}
	if err = svc.SetWorkspaceMember(ctx, owner, tenant, ws, member, "editor"); err != nil {
		t.Fatal("owner could not assign role", err)
	}
	if svc.SetWorkspaceMember(ctx, member, tenant, ws, owner, "admin") == nil {
		t.Fatal("member escalated privileges")
	}
	if svc.SetWorkspaceMember(ctx, owner, other, ws, member, "admin") == nil {
		t.Fatal("cross-tenant assignment allowed")
	}
	token := sha256.Sum256([]byte("session"))
	csrf := sha256.Sum256([]byte("csrf"))
	exec("INSERT INTO sessions(token_hash,user_id,csrf_hash,expires_at) VALUES($1,$2,$3,now()+interval '1 hour')", token[:], owner, csrf[:])
	mux := http.NewServeMux()
	svc.Register(mux)
	req := httptest.NewRequest("GET", fmt.Sprintf("/v1/tenants/%s/members", tenant), nil)
	req.AddCookie(&http.Cookie{Name: "__Host-flenoq-session", Value: "session"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list members: %d", rec.Code)
	}
	req = httptest.NewRequest("GET", fmt.Sprintf("/v1/tenants/%s/members", other), nil)
	req.AddCookie(&http.Cookie{Name: "__Host-flenoq-session", Value: "session"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("cross-tenant list: %d", rec.Code)
	}
}
