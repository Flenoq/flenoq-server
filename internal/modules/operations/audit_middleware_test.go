package operations

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuditMiddlewarePostgres(t *testing.T) {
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
	makeDB := func(kind string) (string, *pgxpool.Pool) {
		t.Helper()
		var name string
		if e := admin.QueryRow(ctx, "SELECT 'test_audit_'||replace(gen_random_uuid()::text,'-','')").Scan(&name); e != nil {
			t.Fatal(e)
		}
		if _, e := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)") })
		cfg, e := pgxpool.ParseConfig(dsn)
		if e != nil {
			t.Fatal(e)
		}
		cfg.ConnConfig.Database = name
		pool, e := pgxpool.NewWithConfig(ctx, cfg)
		if e != nil {
			t.Fatal(e)
		}
		conn, e := pool.Acquire(ctx)
		if e != nil {
			t.Fatal(e)
		}
		e = database.Migrate(ctx, conn.Conn(), kind)
		conn.Release()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(pool.Close)
		return name, pool
	}
	_, system := makeDB("system")
	wsName, ws := makeDB("workspace")
	var user, tenant, workspace string
	if err = system.QueryRow(ctx, "INSERT INTO users(issuer,subject) VALUES('test','user') RETURNING id").Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err = system.QueryRow(ctx, "INSERT INTO tenants(name) VALUES('tenant') RETURNING id").Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	if _, err = system.Exec(ctx, "INSERT INTO tenant_memberships VALUES($1,$2,'owner')", tenant, user); err != nil {
		t.Fatal(err)
	}
	if err = system.QueryRow(ctx, "INSERT INTO workspaces(tenant_id,name,state,created_by,database_name) VALUES($1,'workspace','active',$2,$3) RETURNING id", tenant, user, wsName).Scan(&workspace); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	raw, _ := json.Marshal(map[string]string{"Database": wsName, "User": cfg.ConnConfig.User, "Password": cfg.ConnConfig.Password})
	sealed, err := vault.Seal(raw, "workspace-db:"+workspace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = system.Exec(ctx, "UPDATE workspaces SET secret_ref=$2 WHERE id=$1", workspace, sealed); err != nil {
		t.Fatal(err)
	}
	digest := func(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
	if _, err = system.Exec(ctx, "INSERT INTO sessions(token_hash,user_id,csrf_hash,expires_at) VALUES($1,$2,$3,now()+interval '1 hour')", digest("session"), user, digest("csrf")); err != nil {
		t.Fatal(err)
	}
	if _, err = system.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,'test',$3,ARRAY['messages:send'])", tenant, workspace, digest("api-key-secret")); err != nil {
		t.Fatal(err)
	}
	if _, err = system.Exec(ctx, "INSERT INTO mcp_oauth_clients(id,name,redirect_uris) VALUES('test-client','test',ARRAY['http://127.0.0.1/callback'])"); err != nil {
		t.Fatal(err)
	}
	var grant string
	if err = system.QueryRow(ctx, `INSERT INTO mcp_oauth_grants(client_id,user_id,tenant_id,workspace_id,scopes,resource,expires_at)
 VALUES('test-client',$1,$2,$3,ARRAY['messages:send'],'https://example.test/v1',now()+interval '1 hour') RETURNING id`, user, tenant, workspace).Scan(&grant); err != nil {
		t.Fatal(err)
	}
	if _, err = system.Exec(ctx, `INSERT INTO mcp_oauth_tokens(access_hash,refresh_hash,grant_id,access_expires_at,refresh_expires_at)
 VALUES($1,$2,$3,now()+interval '1 hour',now()+interval '1 hour')`, digest("oauth-token"), digest("refresh"), grant); err != nil {
		t.Fatal(err)
	}
	svc := &workspaceaccess.Service{System: system, Identity: identity.NewLocal(system, vault, "https://example.test"), Vault: vault, Base: cfg.ConnConfig, CLIResource: "https://example.test/v1"}
	defer svc.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/tenants/{tenant}/workspaces/{workspace}/messages/{message}", func(w http.ResponseWriter, r *http.Request) {
		if svc.Authorize(r, r.PathValue("tenant"), r.PathValue("workspace"), "messages:send", true) != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		w.WriteHeader(201)
	})
	handler := AuditMiddleware(svc, mux, slog.New(slog.NewTextHandler(io.Discard, nil)))
	message := "00000000-0000-0000-0000-000000000001"
	path := fmt.Sprintf("/v1/tenants/%s/workspaces/%s/messages/%s?secret=not-for-logs", tenant, workspace, message)
	request := func(path, key string) int {
		r := httptest.NewRequest("POST", path, strings.NewReader("private payload"))
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		} else {
			r.AddCookie(&http.Cookie{Name: "__Host-flenoq-session", Value: "session"})
			r.Header.Set("X-CSRF-Token", "csrf")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Code
	}
	if request(path, "") != 201 || request(path, "api-key-secret") != 201 || request(path, "oauth-token") != 201 || request(path, "bad-key") != 403 {
		t.Fatal("unexpected authorization result")
	}
	var count int
	if err = ws.QueryRow(ctx, "SELECT count(*) FROM workspace_audit").Scan(&count); err != nil || count != 3 {
		t.Fatalf("audit count %d %v", count, err)
	}
	var kinds int
	if err = ws.QueryRow(ctx, "SELECT count(DISTINCT actor_kind) FROM workspace_audit WHERE resource_id=$1 AND resource NOT LIKE '%not-for-logs%' AND action NOT LIKE '%private%'", message).Scan(&kinds); err != nil || kinds != 3 {
		t.Fatalf("audit actor or redaction %d %v", kinds, err)
	}
	r := httptest.NewRequest("POST", path, nil)
	r = r.WithContext(workspaceaccess.WithDelegatedPrincipal(r.Context(), user, tenant, workspace, func(p string) bool { return p == "messages:send" }))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	if rec.Code != 201 {
		t.Fatal("delegated request denied", rec.Code)
	}
	if err = ws.QueryRow(ctx, "SELECT count(*) FROM workspace_audit WHERE actor_kind='oauth-user' AND actor_id=$1", user).Scan(&count); err != nil || count != 2 {
		t.Fatalf("delegated audit %d %v", count, err)
	}
}
