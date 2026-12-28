package mcpauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/mcpremote"
	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func hash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

// Requires a disposable PostgreSQL instance; creates and drops its own database.
func TestOAuthFlowPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	admin, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close(ctx)
	name := fmt.Sprintf("test_mcp_%x", hash(t.Name() + fmt.Sprint(os.Getpid()))[:8])
	ident := pgx.Identifier{name}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE DATABASE "+ident); e != nil {
		t.Fatal(e)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.Database = name
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	conn, e := db.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	e = database.Migrate(ctx, conn.Conn(), "system")
	conn.Release()
	if e != nil {
		t.Fatal(e)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := db.Exec(ctx, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	var user, other, tenant, otherTenant, ws, otherWS string
	scan := func(sql string, dst *string, args ...any) {
		t.Helper()
		if e := db.QueryRow(ctx, sql, args...).Scan(dst); e != nil {
			t.Fatal(e)
		}
	}
	scan("INSERT INTO users(issuer,subject) VALUES('local','a') RETURNING id", &user)
	scan("INSERT INTO users(issuer,subject) VALUES('local','b') RETURNING id", &other)
	scan("INSERT INTO tenants(name) VALUES('Tenant A') RETURNING id", &tenant)
	scan("INSERT INTO tenants(name) VALUES('Tenant B') RETURNING id", &otherTenant)
	scan("INSERT INTO workspaces(tenant_id,name,created_by,state) VALUES($1,'A',$2,'active') RETURNING id", &ws, tenant, user)
	scan("INSERT INTO workspaces(tenant_id,name,created_by,state) VALUES($1,'B',$2,'active') RETURNING id", &otherWS, otherTenant, other)
	exec("INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner'),($3,$4,'owner')", tenant, user, otherTenant, other)
	exec("INSERT INTO sessions(token_hash,user_id,csrf_hash,expires_at) VALUES($1,$2,$3,now()+interval '1 hour')", hash("session"), user, hash("csrf"))
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	workspaceDB := name + "_ws"
	wsIdent := pgx.Identifier{workspaceDB}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE DATABASE "+wsIdent); e != nil {
		t.Fatal(e)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+wsIdent+" WITH (FORCE)")
	wsCfg := cfg.ConnConfig.Copy()
	wsCfg.Database = workspaceDB
	if wsCfg.Password == "" {
		wsCfg.Password = "test-only-trust"
	}
	wsConn, e := pgx.ConnectConfig(ctx, wsCfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = database.Migrate(ctx, wsConn, "workspace"); e != nil {
		t.Fatal(e)
	}
	wsConn.Close(ctx)
	raw, _ := json.Marshal(map[string]string{"Database": workspaceDB, "User": wsCfg.User, "Password": wsCfg.Password})
	sealed, e := vault.Seal(raw, "workspace-db:"+ws)
	if e != nil {
		t.Fatal(e)
	}
	exec("UPDATE workspaces SET database_name=$2,secret_ref=$3 WHERE id=$1", ws, workspaceDB, sealed)
	serviceDB := db
	if os.Getenv("TEST_MCP_RESTRICTED") == "1" {
		roles := []string{name + "_api", name + "_worker", name + "_operator"}
		for _, role := range roles {
			ident := pgx.Identifier{role}.Sanitize()
			if _, e = admin.Exec(ctx, "CREATE ROLE "+ident+" NOLOGIN"); e != nil {
				t.Fatal(e)
			}
		}
		defer func() {
			for _, role := range roles {
				ident := pgx.Identifier{role}.Sanitize()
				_, _ = db.Exec(ctx, "DROP OWNED BY "+ident)
				_, _ = admin.Exec(ctx, "DROP ROLE "+ident)
			}
		}()
		grants, e := os.ReadFile("../../../ops/system-grants.sql")
		if e != nil {
			t.Fatal(e)
		}
		sql := strings.NewReplacer(`:"api_role"`, pgx.Identifier{roles[0]}.Sanitize(),
			`:"worker_role"`, pgx.Identifier{roles[1]}.Sanitize(),
			`:"operator_role"`, pgx.Identifier{roles[2]}.Sanitize()).Replace(string(grants))
		if _, e = db.Exec(ctx, sql); e != nil {
			t.Fatal(e)
		}
		restrictedCfg, e := pgxpool.ParseConfig(dsn)
		if e != nil {
			t.Fatal(e)
		}
		restrictedCfg.ConnConfig.Database = name
		restrictedCfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
			_, err := c.Exec(ctx, "SET ROLE "+pgx.Identifier{roles[0]}.Sanitize())
			return err
		}
		serviceDB, e = pgxpool.NewWithConfig(ctx, restrictedCfg)
		if e != nil {
			t.Fatal(e)
		}
		defer serviceDB.Close()
	}
	auth := identity.NewLocal(serviceDB, vault, "https://example.test")
	oauth := &mcpauth.Service{DB: serviceDB, Identity: auth, Origin: "https://example.test"}
	mux := http.NewServeMux()
	oauth.Register(mux)
	accessService := &workspaceaccess.Service{System: serviceDB, Identity: auth, Vault: vault, Base: cfg.ConnConfig, CLIResource: "https://example.test/v1"}
	defer accessService.Close()
	mux.Handle("/mcp", &mcpremote.Server{Auth: oauth, Access: accessService})
	call := func(method, path string, body string, headers map[string]string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, r)
		if out.Code != want {
			t.Fatalf("%s %s: got %d want %d", method, strings.Split(path, "?")[0], out.Code, want)
		}
		return out
	}
	decode := func(r *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var v map[string]any
		if e := json.Unmarshal(r.Body.Bytes(), &v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	jsonH := map[string]string{"Content-Type": "application/json"}
	reg := decode(call("POST", "/auth/oauth/register", `{"client_name":"Test","redirect_uris":["http://127.0.0.1:1234/callback"],"token_endpoint_auth_method":"none"}`, jsonH, 201))
	client := reg["client_id"].(string)
	verifier := strings.Repeat("a", 43)
	challenge := base64.RawURLEncoding.EncodeToString(hash(verifier))
	q := url.Values{"client_id": {client}, "redirect_uri": {"http://127.0.0.1:1234/callback"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {challenge}, "state": {"state-value"}, "scope": {"messages:read"}, "resource": {"https://example.test/mcp"}}
	authz := call("GET", "/auth/oauth/authorize?"+q.Encode(), "", nil, 303)
	dest, e := url.Parse(authz.Header().Get("Location"))
	if e != nil {
		t.Fatal(e)
	}
	request := dest.Query().Get("request")
	if len(request) != 43 {
		t.Fatal("missing request")
	}
	cookie := map[string]string{"Cookie": "__Host-flenoq-session=session", "X-CSRF-Token": "csrf", "Content-Type": "application/json"}
	path := "/v1/mcp/consent/" + request
	info := decode(call("GET", path, "", cookie, 200))
	if len(info["workspaces"].([]any)) != 1 {
		t.Fatal("cross-tenant workspace leaked")
	}
	call("POST", path, fmt.Sprintf(`{"approve":true,"tenant_id":"%s","workspace_id":"%s"}`, otherTenant, otherWS), cookie, 403)
	noCSRF := map[string]string{"Cookie": "__Host-flenoq-session=session", "Content-Type": "application/json"}
	call("POST", path, `{"approve":false}`, noCSRF, 403)
	approved := decode(call("POST", path, fmt.Sprintf(`{"approve":true,"tenant_id":"%s","workspace_id":"%s"}`, tenant, ws), cookie, 200))
	dest, e = url.Parse(approved["redirect_uri"].(string))
	if e != nil {
		t.Fatal(e)
	}
	if dest.Query().Get("state") != "state-value" || dest.Query().Get("iss") != "https://example.test" {
		t.Fatal("missing state or issuer")
	}
	code := dest.Query().Get("code")
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "redirect_uri": {"http://127.0.0.1:1234/callback"},
		"code": {code}, "code_verifier": {strings.Repeat("b", 43)}, "resource": {"https://example.test/mcp"}}
	formH := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	call("POST", "/auth/oauth/token", form.Encode(), formH, 400)
	form.Set("code_verifier", verifier)
	tok := decode(call("POST", "/auth/oauth/token", form.Encode(), formH, 200))
	call("POST", "/auth/oauth/token", form.Encode(), formH, 400)
	access := tok["access_token"].(string)
	otherOrigin := &mcpauth.Service{DB: serviceDB, Origin: "https://other.example.test"}
	wrongAudience := httptest.NewRequest("POST", "/mcp", nil)
	wrongAudience.Header.Set("Authorization", "Bearer "+access)
	if _, ok := otherOrigin.Authenticate(wrongAudience); ok {
		t.Fatal("token accepted for another audience")
	}

	challengeResp := call("POST", "/mcp", "{}", nil, 401)
	if !strings.Contains(challengeResp.Header().Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatal("missing discovery challenge")
	}
	mcpH := map[string]string{"Authorization": "Bearer " + access, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	initResp := call("POST", "/mcp", init, mcpH, 200)
	if !strings.Contains(initResp.Body.String(), "flenoq") {
		t.Fatal("MCP initialization failed")
	}
	list := call("POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, mcpH, 200)
	if !strings.Contains(list.Body.String(), "flenoq_messages_list") || strings.Contains(list.Body.String(), "flenoq_message_send") {
		t.Fatal("unexpected tools")
	}
	read := call("POST", "/mcp", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"flenoq_messages_list","arguments":{}}}`, mcpH, 200)
	if !strings.Contains(read.Body.String(), "items") || strings.Contains(read.Body.String(), `"isError":true`) {
		t.Fatalf("read failed: %s", read.Body.String())
	}
	exec("DELETE FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user)
	removed := call("POST", "/mcp", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"flenoq_messages_list","arguments":{}}}`, mcpH, 200)
	if !strings.Contains(removed.Body.String(), "access denied") {
		t.Fatalf("membership not enforced: %s", removed.Body.String())
	}
	exec("INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner')", tenant, user)
	denied := call("POST", "/mcp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"flenoq_test_mode","arguments":{}}}`, mcpH, 200)
	if !strings.Contains(denied.Body.String(), "insufficient scope") {
		t.Fatalf("scope not enforced: %s", denied.Body.String())
	}
	evil := map[string]string{"Authorization": "Bearer " + access, "Origin": "https://evil.example"}
	call("POST", "/mcp", "{}", evil, 403)
	// Provider access is not implied by message access.
	providerDenied := call("POST", "/mcp", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"flenoq_email_providers_list","arguments":{}}}`, mcpH, 200)
	if !strings.Contains(providerDenied.Body.String(), "insufficient scope") {
		t.Fatal("provider scope not enforced")
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {tok["refresh_token"].(string)}, "resource": {"https://example.test/mcp"}}
	rotated := decode(call("POST", "/auth/oauth/token", refresh.Encode(), formH, 200))
	call("POST", "/mcp", init, mcpH, 401)
	mcpH["Authorization"] = "Bearer " + rotated["access_token"].(string)
	call("POST", "/mcp", init, mcpH, 200)
	call("POST", "/auth/oauth/token", refresh.Encode(), formH, 400)
	call("POST", "/mcp", init, mcpH, 401)
	// A separate grant explicitly authorizes provider management.
	q.Set("scope", "providers:read providers:manage templates:read templates:write")
	// A second authorization code can be redeemed only once, even concurrently.
	next := call("GET", "/auth/oauth/authorize?"+q.Encode(), "", nil, 303)
	nextURL, _ := url.Parse(next.Header().Get("Location"))
	nextPath := "/v1/mcp/consent/" + nextURL.Query().Get("request")
	second := decode(call("POST", nextPath, fmt.Sprintf(`{"approve":true,"tenant_id":"%s","workspace_id":"%s"}`, tenant, ws), cookie, 200))
	secondURL, _ := url.Parse(second["redirect_uri"].(string))
	form.Set("code", secondURL.Query().Get("code"))
	results := make(chan *httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		go func() {
			req := httptest.NewRequest("POST", "/auth/oauth/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			mux.ServeHTTP(out, req)
			results <- out
		}()
	}
	first, last := <-results, <-results
	if first.Code != 200 {
		first, last = last, first
	}
	if first.Code != 200 || last.Code != 400 {
		t.Fatalf("concurrent exchange: %d / %d", first.Code, last.Code)
	}
	secondToken := decode(first)["access_token"].(string)
	mcpH["Authorization"] = "Bearer " + secondToken
	call("POST", "/mcp", init, mcpH, 200)
	add := call("POST", "/mcp", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"flenoq_email_provider_add","arguments":{"name":"Relay","config":{"host":"smtp.example.test","port":587,"username":"","from":"sender@example.test","tls":"starttls","rate_per_second":10}}}}`, mcpH, 200)
	if strings.Contains(add.Body.String(), `"isError":true`) || !strings.Contains(add.Body.String(), `"id"`) {
		t.Fatalf("provider add: %s", add.Body.String())
	}
	listProviders := call("POST", "/mcp", `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"flenoq_email_providers_list","arguments":{}}}`, mcpH, 200)
	if !strings.Contains(listProviders.Body.String(), "Relay") || strings.Contains(listProviders.Body.String(), "password") {
		t.Fatalf("provider list: %s", listProviders.Body.String())
	}
	tpl := call("POST", "/mcp", `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"flenoq_template_create","arguments":{"template":{"name":"welcome","subject":"Hello {{.Name}}","html":"<p>Hello {{.Name}}</p>"}}}}`, mcpH, 200)
	if strings.Contains(tpl.Body.String(), `"isError":true`) || !strings.Contains(tpl.Body.String(), "version_id") {
		t.Fatalf("template create failed: %s", tpl.Body.String())
	}
	exec("DELETE FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user)
	deniedProvider := call("POST", "/mcp", `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"flenoq_email_providers_list","arguments":{}}}`, mcpH, 200)
	if !strings.Contains(deniedProvider.Body.String(), "access denied") {
		t.Fatal("provider membership not enforced")
	}
	exec("INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner')", tenant, user)

	var grant string
	scan("SELECT id FROM mcp_oauth_grants WHERE user_id=$1 AND revoked_at IS NULL", &grant, user)
	call("DELETE", "/v1/mcp/connections/"+grant, "", noCSRF, 403)
	call("DELETE", "/v1/mcp/connections/"+grant, "", cookie, 204)
	call("POST", "/mcp", init, mcpH, 401)

	// CLI grants are bound to /v1, a workspace, scopes and current membership.
	q.Set("resource", "https://example.test/mcp")
	q.Set("scope", "messages:send")
	call("GET", "/auth/oauth/authorize?"+q.Encode(), "", nil, 400)
	q.Set("resource", "https://example.test/v1")
	q.Set("client_id", mcpauth.CLIClientID)
	form.Set("client_id", mcpauth.CLIClientID)
	q.Set("scope", "messages:send messages:read")
	start := call("GET", "/auth/oauth/authorize?"+q.Encode(), "", nil, 303)
	cliURL, _ := url.Parse(start.Header().Get("Location"))
	cliInfo := decode(call("GET", "/v1/mcp/consent/"+cliURL.Query().Get("request"), "", cookie, 200))
	if cliInfo["resource"] != "https://example.test/v1" {
		t.Fatal("wrong consent resource")
	}
	approvedCLI := decode(call("POST", "/v1/mcp/consent/"+cliURL.Query().Get("request"), fmt.Sprintf(`{"approve":true,"tenant_id":"%s","workspace_id":"%s"}`, tenant, ws), cookie, 200))
	callback, _ := url.Parse(approvedCLI["redirect_uri"].(string))
	form.Set("code", callback.Query().Get("code"))
	form.Set("resource", "https://example.test/mcp")
	call("POST", "/auth/oauth/token", form.Encode(), formH, 400)
	form.Set("resource", "https://example.test/v1")
	cliToken := decode(call("POST", "/auth/oauth/token", form.Encode(), formH, 200))
	if cliToken["tenant_id"] != tenant || cliToken["workspace_id"] != ws {
		t.Fatal("missing CLI workspace")
	}
	cliH := map[string]string{"Authorization": "Bearer " + cliToken["access_token"].(string), "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	call("POST", "/mcp", init, cliH, 401)
	check := func(tenantID, workspace, permission string) bool {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", cliH["Authorization"])
		return accessService.Authorize(r, tenantID, workspace, permission, false) == nil
	}
	if !check(tenant, ws, "messages:send") || check(otherTenant, otherWS, "messages:read") || check(tenant, ws, "providers:manage") {
		t.Fatal("CLI scope isolation failed")
	}
	exec("DELETE FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user)
	if check(tenant, ws, "messages:read") {
		t.Fatal("CLI membership not revalidated")
	}
	exec("INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner')", tenant, user)

}
