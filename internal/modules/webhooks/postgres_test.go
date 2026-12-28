package webhooks

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWebhookOutboxPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	schema := "webhook_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, e = pool.Exec(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal(e)
	}
	defer pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	_, e = db.Exec(ctx, `CREATE TABLE messages(id uuid PRIMARY KEY,status text); CREATE TABLE delivery_events(id uuid PRIMARY KEY,message_id uuid,kind text,occurred_at timestamptz)`)
	if e != nil {
		t.Fatal(e)
	}
	migration, e := os.ReadFile("../../platform/database/migrations/workspace/016_webhooks.sql")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, string(migration)); e != nil {
		t.Fatal(e)
	}
	endpoint := uuid.NewString()
	message := uuid.NewString()
	if _, e = db.Exec(ctx, "INSERT INTO webhook_endpoints(id,url,kinds,secret) VALUES($1,'https://example.org',ARRAY['message.queued','message.accepted','automation.step'],'x')", endpoint); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO messages VALUES($1,'queued');", message); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "UPDATE messages SET status='accepted' WHERE id=$1", message); e != nil {
		t.Fatal(e)
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(ctx)
	run, step := uuid.NewString(), uuid.NewString()
	if e = EnqueueAutomation(ctx, tx, endpoint, run, step); e != nil {
		t.Fatal(e)
	}
	if e = EnqueueAutomation(ctx, tx, endpoint, run, step); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	var n int
	if e = db.QueryRow(ctx, "SELECT count(*) FROM webhook_deliveries").Scan(&n); e != nil || n != 3 {
		t.Fatalf("outbox count %d %v", n, e)
	}
}
