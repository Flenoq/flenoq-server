package operations

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDiagnosticFilters(t *testing.T) {
	for _, q := range []string{"type=bad", "limit=0", "limit=201", "status=secret", "resource_id=bad", "cursor=bad", "since=bad", "since=2025-01-02T00:00:00Z&until=2025-01-01T00:00:00Z"} {
		if _, ok := parseDiagnosticFilter(httptest.NewRequest("GET", "/diagnostics?"+q, nil)); ok {
			t.Errorf("accepted %s", q)
		}
	}
	f, ok := parseDiagnosticFilter(httptest.NewRequest("GET", "/diagnostics?type=incoming&limit=2&status=delivered", nil))
	if !ok || f.Type != "incoming" || f.Limit != 2 {
		t.Fatal(f, ok)
	}
}
func TestDiagnosticRedaction(t *testing.T) {
	d := diagnostic{Type: "outgoing", Kind: "https://private.example/token", Status: "failed"}
	safeDiagnostic(&d, false, "")
	if d.Kind != "other" || d.Reason != "attempts_exhausted" {
		t.Fatal(d)
	}
	d = diagnostic{Type: "incoming", Kind: "secret", Status: "secret"}
	safeDiagnostic(&d, false, "")
	if d.Kind != "other" || d.Status != "unknown" {
		t.Fatal(d)
	}
	d = diagnostic{Type: "messages", Kind: "message", Status: "failed"}
	safeDiagnostic(&d, false, "smtp_recipient_rejected")
	if d.Reason != "smtp_recipient_rejected" {
		t.Fatal(d)
	}
	d = diagnostic{Type: "messages", Kind: "message", Status: "failed"}
	safeDiagnostic(&d, false, "password=secret")
	if d.Reason != "operation_failed" {
		t.Fatal(d)
	}
}

func TestDiagnosticsPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_diagnostics_%d", time.Now().UnixNano())
	ident := pgx.Identifier{name}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)") }()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	err = database.Migrate(ctx, conn, "workspace")
	_ = conn.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var indexCount int
	if err = db.QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema()
	 AND indexname=ANY($1)`, []string{"messages_diagnostics_time", "delivery_events_diagnostics_time", "webhook_deliveries_diagnostics_time", "delivery_events_diagnostics_resource", "webhook_deliveries_diagnostics_resource"}).Scan(&indexCount); err != nil || indexCount != 5 {
		t.Fatalf("diagnostic indexes: %d %v", indexCount, err)
	}
	var message, endpoint string
	err = db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,status)
 VALUES('secret-key',decode('01','hex'),'secret@example.com','secret subject','secret body','failed') RETURNING id`).Scan(&message)
	if err != nil {
		t.Fatal(err)
	}
	err = db.QueryRow(ctx, `INSERT INTO webhook_endpoints(id,url,kinds,secret)
 VALUES(gen_random_uuid(),'https://secret.example/private',ARRAY['message.failed'],decode('01','hex')) RETURNING id`).Scan(&endpoint)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `INSERT INTO delivery_events(message_id,source_id,payload_hash,kind,occurred_at)
 VALUES($1,'secret-source',decode('01','hex'),'hard_bounce',now())`, message)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(ctx, `INSERT INTO webhook_deliveries(endpoint_id,event_key,kind,resource_id,status,attempts)
 VALUES($1,'secret-key','https://secret.example/token',$2,'failed',8)`, endpoint, message)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		access diagnosticAccess
		want   int
	}{{diagnosticAccess{}, 0}, {diagnosticAccess{Messages: true}, 2}, {diagnosticAccess{Outgoing: true}, 1}, {diagnosticAccess{true, true}, 3}} {
		items, next, err := queryDiagnostics(ctx, db, diagnosticFilter{Type: "all", Limit: 50}, tc.access)
		if err != nil || len(items) != tc.want || next != "" {
			t.Fatalf("access %+v: %+v %q %v", tc.access, items, next, err)
		}
		raw, _ := json.Marshal(items)
		if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "https://") {
			t.Fatalf("leaked payload: %s", raw)
		}
	}
	items, next, err := queryDiagnostics(ctx, db, diagnosticFilter{Type: "all", Resource: message, Limit: 1}, diagnosticAccess{true, true})
	if err != nil || len(items) != 1 || next == "" {
		t.Fatal(items, next, err)
	}
	f, ok := parseDiagnosticFilter(httptest.NewRequest("GET", "/diagnostics?cursor="+next, nil))
	if !ok {
		t.Fatal("invalid cursor")
	}
	f.Limit = 2
	rest, last, err := queryDiagnostics(ctx, db, f, diagnosticAccess{true, true})
	if err != nil || len(rest) != 2 || last != "" {
		t.Fatal(rest, last, err)
	}
	items, _, err = queryDiagnostics(ctx, db, diagnosticFilter{Type: "incoming", Status: "hard_bounce", Limit: 50}, diagnosticAccess{Messages: true})
	if err != nil || len(items) != 1 || items[0].Reason != "recipient_rejected" {
		t.Fatal(items, err)
	}
	// Exercise the actual authorization and workspace resolution path with
	// audience-bound delegated scopes, not just the query's source flags.
	if _, err = db.Exec(ctx, `CREATE TABLE workspaces(id uuid PRIMARY KEY,tenant_id uuid,state text,secret_ref bytea,database_name text);
 CREATE TABLE effective_workspace_memberships(workspace_id uuid,tenant_id uuid,user_id uuid,role text);
 CREATE TABLE effective_tenant_memberships(tenant_id uuid,user_id uuid,role text)`); err != nil {
		t.Fatal(err)
	}
	const tenant = "00000000-0000-0000-0000-000000000001"
	const workspace = "00000000-0000-0000-0000-000000000002"
	const user = "00000000-0000-0000-0000-000000000003"
	vault, err := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	cred, _ := json.Marshal(map[string]string{"Database": name, "User": cfg.ConnConfig.User, "Password": cfg.ConnConfig.Password})
	blob, err := vault.Seal(cred, "workspace-db:"+workspace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO workspaces VALUES($1,$2,'active',$3,$4)", workspace, tenant, blob, name); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO effective_workspace_memberships VALUES($1,$2,$3,'viewer')", workspace, tenant, user); err != nil {
		t.Fatal(err)
	}
	access := &workspaceaccess.Service{System: db, Vault: vault, Base: cfg.ConnConfig.Copy()}
	defer access.Close()
	svc := Service{Access: access}
	call := func(tenantPath, wsPath, filter string, allow func(string) bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/diagnostics?"+filter, nil)
		req.SetPathValue("tenant", tenantPath)
		req.SetPathValue("workspace", wsPath)
		req = req.WithContext(workspaceaccess.WithDelegatedPrincipal(ctx, user, tenant, workspace, allow))
		rec := httptest.NewRecorder()
		svc.diagnostics(rec, req)
		return rec
	}
	messageOnly := func(p string) bool { return p == "messages:read" }
	rec := call(tenant, workspace, "type=all", messageOnly)
	var page struct {
		Items []diagnostic `json:"items"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != 2 {
		t.Fatalf("authorized sources: %d %s", rec.Code, rec.Body)
	}
	for _, item := range page.Items {
		if item.Type == "outgoing" {
			t.Fatal("outgoing leaked")
		}
	}
	rec = call(tenant, workspace, "type=all", func(p string) bool { return p == "webhooks:read" })
	page.Items = nil
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].Type != "outgoing" {
		t.Fatalf("outgoing-only scope: %d %s", rec.Code, rec.Body)
	}
	for _, tc := range []struct {
		tenant, ws, filter string
		allow              func(string) bool
	}{
		{tenant, workspace, "type=outgoing", messageOnly},
		{tenant, workspace, "type=all", func(string) bool { return false }},
		{"00000000-0000-0000-0000-000000000004", workspace, "type=all", messageOnly},
		{tenant, "00000000-0000-0000-0000-000000000005", "type=all", messageOnly},
	} {
		if rec = call(tc.tenant, tc.ws, tc.filter, tc.allow); rec.Code != 403 {
			t.Fatalf("expected forbidden: %d %s", rec.Code, rec.Body)
		}
	}
}
