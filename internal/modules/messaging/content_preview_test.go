package messaging

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSentContentPostgres(t *testing.T) {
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
	schema := "preview_" + strings.ReplaceAll(uuid.NewString(), "-", "")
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
	_, err = db.Exec(ctx, `CREATE TABLE messages(id uuid,subject text,html text,text_body text,status text,content_redacted_at timestamptz);
 CREATE TABLE workspace_audit(actor_id uuid,action text,message_id uuid);`)
	if err != nil {
		t.Fatal(err)
	}
	id, actor := uuid.NewString(), uuid.NewString()
	if _, err = db.Exec(ctx, "INSERT INTO messages VALUES($1,'subject','body','text','accepted',NULL)", id); err != nil {
		t.Fatal(err)
	}
	out, err := readSentContent(ctx, db, id, actor)
	if err != nil || out["html"] != "body" {
		t.Fatal(out, err)
	}
	var count int
	if err = db.QueryRow(ctx, "SELECT count(*) FROM workspace_audit WHERE action='sent-content-viewed' AND actor_id=$1", actor).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if _, err = db.Exec(ctx, "UPDATE messages SET content_redacted_at=now() WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err = readSentContent(ctx, db, id, actor); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	if _, err = readSentContent(ctx, db, "invalid", actor); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
}
