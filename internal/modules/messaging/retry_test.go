package messaging

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRetryFailedMessagePostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_retry_%d", time.Now().UnixNano())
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

	insert := func(key, status string) string {
		t.Helper()
		var id string
		if err := db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,status,failure_code,smtp_code)
 VALUES($1,'x','to@example.test','Hello','<p>Hi</p>',$2,'smtp_helo_rejected',504) RETURNING id`, key, status).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	retry := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/messages/"+id+"/retry", nil)
		r.Header.Set("Authorization", "Bearer test")
		r.SetPathValue("message", id)
		w := httptest.NewRecorder()
		(&Service{}).retryMessage(w, r, db, "workspace")
		return w
	}

	failedID := insert("retry-failed", "failed")
	if rec := retry(failedID); rec.Code != 200 {
		t.Fatalf("retry failed: %d %s", rec.Code, rec.Body.String())
	}
	var status, code string
	var jobs int
	if err = db.QueryRow(ctx, "SELECT status,failure_code,(SELECT count(*) FROM delivery_jobs WHERE message_id=$1) FROM messages WHERE id=$1", failedID).Scan(&status, &code, &jobs); err != nil || status != "queued" || code != "" || jobs != 1 {
		t.Fatal(status, code, jobs, err)
	}
	if rec := retry(failedID); rec.Code != 409 {
		t.Fatalf("second retry: %d", rec.Code)
	}

	unknownID := insert("retry-unknown", "unknown")
	if rec := retry(unknownID); rec.Code != 409 {
		t.Fatalf("unknown retried: %d", rec.Code)
	}

	if _, err = db.Exec(ctx, "UPDATE workspace_settings SET test_mode=true"); err != nil {
		t.Fatal(err)
	}
	heldID := insert("retry-held", "failed")
	if rec := retry(heldID); rec.Code != 200 {
		t.Fatalf("test mode retry: %d %s", rec.Code, rec.Body.String())
	}
	if err = db.QueryRow(ctx, "SELECT status,(SELECT count(*) FROM delivery_jobs WHERE message_id=$1) FROM messages WHERE id=$1", heldID).Scan(&status, &jobs); err != nil || status != "held" || jobs != 0 {
		t.Fatal(status, jobs, err)
	}
}
