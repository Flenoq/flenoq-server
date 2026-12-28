package contacts

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestTurnstilePostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_turnstile_%d", time.Now().UnixNano())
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
	vault, _ := secrets.New("a", map[string][]byte{"a": make([]byte, 32)})
	s := Service{Store: Store{Vault: vault}}
	req := httptest.NewRequest("PUT", "/", strings.NewReader(`{"site_key":"public-key-123","secret":"private-secret-123456","hostname":"example.com","enabled":true}`))
	rec := httptest.NewRecorder()
	s.putTurnstile(rec, req, db, "workspace")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "private-secret") {
		t.Fatal(rec.Code, rec.Body.String())
	}
	setting, blob, e := readTurnstile(ctx, db)
	if e != nil || !setting.Enabled || setting.Hostname != "example.com" || strings.Contains(string(blob), "private-secret") {
		t.Fatal(setting, e)
	}
	plain, e := vault.Open(blob, "turnstile:workspace")
	if e != nil || string(plain) != "private-secret-123456" {
		t.Fatal(e)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/", nil)
	if s.verifyTurnstile(rec, req, db, "workspace", "", "flenooq_subscribe") || rec.Code != 403 {
		t.Fatal(rec.Code)
	}
	rec = httptest.NewRecorder()
	s.deleteTurnstile(rec, req, db, "workspace")
	if rec.Code != 204 {
		t.Fatal(rec.Code)
	}
	if !s.verifyTurnstile(httptest.NewRecorder(), req, db, "workspace", "", "flenooq_subscribe") {
		t.Fatal("disabled configuration blocked request")
	}
}
