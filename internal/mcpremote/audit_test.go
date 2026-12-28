package mcpremote

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAuditDirectPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_mcp_audit_%d", time.Now().UnixNano())
	ident := pgx.Identifier{name}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
	cfg := admin.Config().Copy()
	cfg.Database = name
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = database.Migrate(ctx, conn, "workspace"); err != nil {
		t.Fatal(err)
	}
	conn.Close(ctx)
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	poolCfg.ConnConfig.Database = name
	db, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := mcpauth.Principal{User: "11111111-1111-1111-1111-111111111111"}
	id := "22222222-2222-2222-2222-222222222222"
	auditDirect(ctx, db, p, "contacts", "upsert", id)
	auditDirect(ctx, db, p, "contacts", "get", "private@example.com")
	auditDirect(ctx, db, p, "workspaceops", "update", id)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	auditDirect(canceled, db, p, "blocks", "put", "secret payload")
	var count int
	if err = db.QueryRow(ctx, "SELECT count(*) FROM workspace_audit").Scan(&count); err != nil || count != 2 {
		t.Fatalf("count %d %v", count, err)
	}
	var actor, kind, action, resource, resourceID string
	if err = db.QueryRow(ctx, "SELECT actor_id,actor_kind,action,resource,resource_id FROM workspace_audit WHERE action='mcp-contacts-upsert'").Scan(&actor, &kind, &action, &resource, &resourceID); err != nil {
		t.Fatal(err)
	}
	if actor != p.User || kind != "oauth-user" || resource != "mcp/contacts" || resourceID != id {
		t.Fatal("incorrect audit context")
	}
	if err = db.QueryRow(ctx, "SELECT count(*) FROM workspace_audit WHERE resource_id IS NULL AND action='mcp-blocks-put'").Scan(&count); err != nil || count != 1 {
		t.Fatal("untrusted ID stored", err)
	}
}
