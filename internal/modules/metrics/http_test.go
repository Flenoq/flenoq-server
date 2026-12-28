package metrics

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOverviewPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "metrics_" + uuid.NewString()
	schema = strings.ReplaceAll(schema, "-", "")
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(ctx, `
 CREATE TABLE messages(id int, status text, delivery_status text, created_at timestamptz);
 CREATE TABLE contacts(created_at timestamptz);
 CREATE TABLE campaigns(created_at timestamptz);
 CREATE TABLE tracking_tokens(token_hash int, message_id int, kind text);
 CREATE TABLE tracking_observations(token_hash int);
 INSERT INTO messages VALUES(1,'accepted','delivered','2026-01-02T00:00:00Z'),(2,'held','unobserved','2026-01-03T00:00:00Z'),(3,'failed','hard_bounce','2025-01-01T00:00:00Z');
 INSERT INTO contacts VALUES('2026-01-02T00:00:00Z');
 INSERT INTO campaigns VALUES('2026-01-02T00:00:00Z');
 INSERT INTO tracking_tokens VALUES(1,1,'open'),(2,1,'click');
 INSERT INTO tracking_observations VALUES(1),(2);`)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 0, 3)
	out, err := load(ctx, db, from, to, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out["contacts"] != nil || out["campaigns"] != nil || out["tracking"] != nil {
		t.Fatal("unauthorized fields exposed", out)
	}
	m := out["messages"].(map[string]int64)
	if m["total"] != 2 || m["accepted"] != 1 || m["held"] != 1 || m["delivered"] != 1 || m["hard_bounce"] != 0 {
		t.Fatal(m)
	}
	out, err = load(ctx, db, from, to, map[string]bool{"contacts:read": true, "campaigns:read": true, "tracking:read": true})
	if err != nil {
		t.Fatal(err)
	}
	if out["contacts"] != int64(1) || out["campaigns"] != int64(1) || out["tracking"].(map[string]int64)["observed_clicks"] != 1 {
		t.Fatal(out)
	}
}
