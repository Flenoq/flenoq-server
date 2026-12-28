package messaging

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestEnrichmentRequiresAuthorization(t *testing.T) {
	r := httptest.NewRequest("POST", "/messages", strings.NewReader(`{"to":"a@example.test","template_version_id":"11111111-1111-1111-1111-111111111111","contact_enrichment":{"contact_id":"22222222-2222-2222-2222-222222222222","fields":{"Name":"first_name"}}}`))
	r.Header.Set("Idempotency-Key", "key")
	w := httptest.NewRecorder()
	(&Service{}).send(w, r, nil, "workspace")
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
func TestContactEnrichmentPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_enrich_%d", time.Now().UnixNano())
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
	conn, e := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if e != nil {
		t.Fatal(e)
	}
	e = database.Migrate(ctx, conn, "workspace")
	conn.Close(ctx)
	if e != nil {
		t.Fatal(e)
	}
	// Isolated minimal authorization tables exercise the real permission query.
	if _, e = db.Exec(ctx, `CREATE SCHEMA test_auth;
 CREATE TABLE test_auth.workspaces(id uuid,tenant_id uuid,state text);
 CREATE TABLE test_auth.workspace_api_keys(tenant_id uuid,workspace_id uuid,secret_hash bytea,permissions text[],revoked_at timestamptz);`); e != nil {
		t.Fatal(e)
	}
	syscfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	syscfg.ConnConfig.Database = name
	syscfg.ConnConfig.RuntimeParams["search_path"] = "test_auth,public"
	sys, e := pgxpool.NewWithConfig(ctx, syscfg)
	if e != nil {
		t.Fatal(e)
	}
	defer sys.Close()
	tenant := "11111111-1111-1111-1111-111111111111"
	ws := "22222222-2222-2222-2222-222222222222"
	only := sha256.Sum256([]byte("send-only"))
	both := sha256.Sum256([]byte("send-and-read"))
	if _, e = sys.Exec(ctx, "INSERT INTO workspaces VALUES($1,$2,'active')", ws, tenant); e != nil {
		t.Fatal(e)
	}
	for _, k := range []struct {
		hash  []byte
		perms []string
	}{{only[:], []string{"messages:send"}}, {both[:], []string{"messages:send", "contacts:read"}}} {
		if _, e = sys.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,secret_hash,permissions) VALUES($1,$2,$3,$4)", tenant, ws, k.hash, k.perms); e != nil {
			t.Fatal(e)
		}
	}
	var contact string
	if e = db.QueryRow(ctx, `INSERT INTO contacts(email,profile) VALUES('a@example.test','{"first_name":"Original","custom":{"secret":"private"}}') RETURNING id`).Scan(&contact); e != nil {
		t.Fatal(e)
	}
	tpl, e := SaveTemplate(ctx, db, "", TemplateInput{Name: "Welcome", Subject: "Hi {{.Name}}", HTML: "<p>{{.Name}}</p>"})
	if e != nil {
		t.Fatal(e)
	}
	svc := Service{Access: &workspaceaccess.Service{System: sys}}
	body := sendRequest{To: "a@example.test", Version: tpl["version_id"], ContactEnrichment: &ContactEnrichment{ContactID: contact, Fields: map[string]string{"Name": "first_name"}}}
	send := func(key, token string, b sendRequest) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(b)
		r := httptest.NewRequest("POST", "/messages", strings.NewReader(string(raw)))
		r.SetPathValue("tenant", tenant)
		r.SetPathValue("workspace", ws)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		svc.send(w, r, db, ws)
		return w
	}
	if w := send("denied", "send-only", body); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	wrong := body
	wrong.To = "other@example.test"
	if w := send("wrong", "send-and-read", wrong); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	sensitive := body
	sensitive.ContactEnrichment = &ContactEnrichment{ContactID: contact, Fields: map[string]string{"Name": "custom.secret"}}
	if w := send("secret", "send-and-read", sensitive); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	explicit := body
	explicit.Variables = map[string]string{"Name": "Override"}
	w := send("explicit", "send-and-read", explicit)
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var result map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	var subject string
	if e = db.QueryRow(ctx, "SELECT subject FROM messages WHERE id=$1", result["id"]).Scan(&subject); e != nil || subject != "Hi Override" {
		t.Fatal(subject, e)
	}
	w = send("stable", "send-and-read", body)
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var first map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &first)
	if _, e = db.Exec(ctx, `UPDATE contacts SET profile='{"first_name":"Changed"}' WHERE id=$1`, contact); e != nil {
		t.Fatal(e)
	}
	w = send("stable", "send-and-read", body)
	var replay map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &replay)
	if w.Code != 202 || replay["id"] != first["id"] {
		t.Fatal(w.Code, w.Body.String())
	}
	if e = db.QueryRow(ctx, "SELECT subject FROM messages WHERE id=$1", first["id"]).Scan(&subject); e != nil || subject != "Hi Original" {
		t.Fatal(subject, e)
	}
	if w = send("stable", "send-and-read", explicit); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
}
