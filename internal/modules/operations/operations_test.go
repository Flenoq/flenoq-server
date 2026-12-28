package operations

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOperationsPostgres(t *testing.T) {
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
	var name string
	if err = admin.QueryRow(ctx, "SELECT 'test_ops_'||replace(gen_random_uuid()::text,'-','')").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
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
	conn, err := db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = database.Migrate(ctx, conn.Conn(), "workspace")
	conn.Release()
	if err != nil {
		t.Fatal(err)
	}
	const actor = "00000000-0000-0000-0000-000000000001"
	var message string
	if err = db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,status,created_at)
 VALUES('old',$1,'private@example.test','private','private','accepted',now()-interval '10 days') RETURNING id`, []byte("hash")).Scan(&message); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "CREATE TABLE tenant_retention_policies(tenant_id uuid,category text,days integer,revision bigint,PRIMARY KEY(tenant_id,category))"); err != nil {
		t.Fatal(err)
	}
	svc := &Service{Access: &workspaceaccess.Service{System: db}}
	call := func(fn func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string), category, job, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/", bytes.NewBufferString(body))
		req.SetPathValue("tenant", "00000000-0000-0000-0000-000000000002")
		req.SetPathValue("category", category)
		req.SetPathValue("job", job)
		rec := httptest.NewRecorder()
		fn(rec, req, db, actor)
		return rec
	}
	rec := call(svc.preview, "message-content", "", "{}")
	if rec.Code != 409 {
		t.Fatalf("disabled preview: %d", rec.Code)
	}
	const tenant = "00000000-0000-0000-0000-000000000002"
	if _, err = db.Exec(ctx, "INSERT INTO tenant_retention_policies VALUES($1,'tracking',7,1)", tenant); err != nil {
		t.Fatal(err)
	}
	rec = call(svc.preview, "tracking", "", "{}")
	if rec.Code != 200 {
		t.Fatalf("inherited preview: %d %s", rec.Code, rec.Body)
	}
	var inherited struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &inherited) != nil {
		t.Fatal("bad plan")
	}
	if rec = call(svc.confirm, "", inherited.ID, "{}"); rec.Code != 200 {
		t.Fatal("inherited confirm failed")
	}
	if _, err = db.Exec(ctx, "UPDATE retention_jobs SET execute_after=now()-interval '1 second' WHERE id=$1", inherited.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "UPDATE tenant_retention_policies SET revision=revision+1 WHERE tenant_id=$1", tenant); err != nil {
		t.Fatal(err)
	}
	if rec = call(svc.execute, "", inherited.ID, "{}"); rec.Code != 409 {
		t.Fatal("stale inherited policy executed")
	}
	rec = call(svc.policy, "message-content", "", `{"days":2}`)
	if rec.Code != 200 {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	rec = call(svc.preview, "message-content", "", "{}")
	if rec.Code != 200 {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	var plan struct {
		ID    string `json:"id"`
		Count int    `json:"count"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &plan) != nil || plan.Count != 1 {
		t.Fatal("incorrect preview")
	}
	rec = call(svc.confirm, "", plan.ID, "{}")
	if rec.Code != 200 {
		t.Fatalf("confirm: %d", rec.Code)
	}
	rec = call(svc.execute, "", plan.ID, "{}")
	if rec.Code != 409 {
		t.Fatal("delay bypassed")
	}
	if _, err = db.Exec(ctx, "UPDATE retention_jobs SET execute_after=now()-interval '1 second' WHERE id=$1", plan.ID); err != nil {
		t.Fatal(err)
	}
	rec = call(svc.execute, "", plan.ID, "{}")
	if rec.Code != 200 {
		t.Fatalf("execute: %d %s", rec.Code, rec.Body)
	}
	var recipient, subject, key string
	var redacted bool
	if err = db.QueryRow(ctx, "SELECT recipient,subject,idempotency_key,content_redacted_at IS NOT NULL FROM messages WHERE id=$1", message).Scan(&recipient, &subject, &key, &redacted); err != nil || recipient != "" || subject != "" || key != "old" || !redacted {
		t.Fatal("redaction or idempotency preservation failed", err)
	}
	if rec = call(svc.execute, "", plan.ID, "{}"); rec.Code != 409 {
		t.Fatal("repeated execution accepted")
	}
	rec = call(svc.preview, "message-content", "", "{}")
	if json.Unmarshal(rec.Body.Bytes(), &plan) != nil || plan.Count != 0 {
		t.Fatal("redaction repeated")
	}
	if rec = call(svc.confirm, "", plan.ID, "{}"); rec.Code != 200 {
		t.Fatal("confirm failed")
	}
	if rec = call(svc.policy, "message-content", "", `{"days":null}`); rec.Code != 200 {
		t.Fatal("disable failed")
	}
	if rec = call(svc.execute, "", plan.ID, "{}"); rec.Code != 409 {
		t.Fatal("obsolete plan executed")
	}
	req := httptest.NewRequest("GET", "/audit?limit=2", nil)
	rec = httptest.NewRecorder()
	svc.audit(rec, req, db, actor)
	var page struct {
		Items []auditEntry `json:"items"`
		Next  string       `json:"next_cursor"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != 2 || page.Next == "" {
		t.Fatalf("audit page: %d %s", rec.Code, rec.Body)
	}
	req = httptest.NewRequest("GET", fmt.Sprintf("/audit?cursor=%s", page.Next), nil)
	rec = httptest.NewRecorder()
	svc.audit(rec, req, db, actor)
	if rec.Code != 200 {
		t.Fatalf("audit cursor: %d %s", rec.Code, rec.Body)
	}
}
