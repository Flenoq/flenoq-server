package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Uses a newly created database on a disposable PostgreSQL instance only.
func TestCatalogPostgres(t *testing.T) {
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
	name := fmt.Sprintf("test_catalog_%d", os.Getpid())
	ident := pgx.Identifier{name}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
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
	s := &Service{}
	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	s.readProvider(rec, req, db, "")
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"configured":false}` {
		t.Fatalf("unconfigured: %d %s", rec.Code, rec.Body.String())
	}
	if _, err = db.Exec(ctx, `INSERT INTO smtp_providers(name,config,secret,is_default) VALUES('smtp',
 '{"host":"smtp.example.test","port":587,"username":"user","from":"a@example.test","tls":"starttls","rate_per_second":10}', 'private-secret',true)`); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s.readProvider(rec, req, db, "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "private-secret") || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("unsafe provider response: %d", rec.Code)
	}
	if _, err = db.Exec(ctx, `WITH t AS (INSERT INTO templates(name) SELECT 'template '||n FROM generate_series(1,101) n RETURNING id)
 INSERT INTO template_versions(template_id,version,subject,html) SELECT id,1,'subject','<p>body</p>' FROM t`); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s.listTemplates(rec, req, db, "")
	var page struct {
		Items []TemplateSummary `json:"items"`
		Next  string            `json:"next_cursor"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != 100 || page.Next == "" {
		t.Fatalf("first page: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/?cursor="+page.Next, nil)
	rec = httptest.NewRecorder()
	s.listTemplates(rec, req, db, "")
	if json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Next != "" {
		t.Fatal("second page invalid")
	}
	req = httptest.NewRequest("GET", "/?cursor=invalid", nil)
	rec = httptest.NewRecorder()
	s.listTemplates(rec, req, db, "")
	if rec.Code != 400 {
		t.Fatalf("invalid cursor: %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/", nil)
	req.SetPathValue("template", page.Items[0].ID)
	rec = httptest.NewRecorder()
	s.readTemplate(rec, req, db, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"subject":"subject"`) {
		t.Fatalf("detail: %d %s", rec.Code, rec.Body.String())
	}
	req.SetPathValue("template", "invalid")
	rec = httptest.NewRecorder()
	s.readTemplate(rec, req, db, "")
	if rec.Code != 404 {
		t.Fatalf("invalid id: %d", rec.Code)
	}
}

func TestProviderManagementPostgres(t *testing.T) {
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
	name := fmt.Sprintf("test_providers_%d", os.Getpid())
	ident := pgx.Identifier{name}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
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
	vault, err := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	s := Service{Vault: vault}
	create := func(name string) string {
		body := fmt.Sprintf(`{"name":%q,"host":"smtp.example.test","port":587,"username":"u","password":"private","from":"a@example.test","tls":"starttls","rate_per_second":10}`, name)
		rec := httptest.NewRecorder()
		s.saveProvider(rec, httptest.NewRequest("POST", "/", strings.NewReader(body)), db, "ws")
		var out map[string]string
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out["id"] == "" {
			t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
		}
		return out["id"]
	}
	first := create("Primary")
	second := create("Secondary")
	req := httptest.NewRequest("POST", "/", nil)
	req.SetPathValue("provider", second)
	rec := httptest.NewRecorder()
	s.defaultProvider(rec, req, db, "ws")
	if rec.Code != 204 {
		t.Fatalf("default: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.listProviders(rec, httptest.NewRequest("GET", "/", nil), db, "ws")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "private") || strings.Contains(rec.Body.String(), "password") {
		t.Fatal("unsafe list")
	}
	var page struct {
		Items []ProviderView `json:"items"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &page) != nil || len(page.Items) != 2 || page.Items[0].ID != second || !page.Items[0].Default || page.Items[1].ID != first || page.Items[1].Default {
		t.Fatal("invalid provider selection")
	}
	// Existing credentials cannot be redirected to another SMTP endpoint.
	input := ProviderInput{Name: "Renamed", SMTPConfig: SMTPConfig{Host: "smtp.example.test", Port: 587, Username: "u", From: "a@example.test", TLS: "starttls", RatePerSecond: 20}}
	if _, err = s.SaveProvider(ctx, db, "ws", first, input); err != nil {
		t.Fatal(err)
	}
	input.Host = "other.example.test"
	if _, err = s.SaveProvider(ctx, db, "ws", first, input); !errors.Is(err, ErrProviderConflict) {
		t.Fatalf("redirect allowed: %v", err)
	}
	var blob []byte
	if err = db.QueryRow(ctx, "SELECT secret FROM smtp_providers WHERE id=$1", first).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	plain, err := vault.Open(blob, "smtp:ws")
	if err != nil || string(plain) != "private" {
		t.Fatal("credential not preserved")
	}
	if err = DeleteProvider(ctx, db, second); !errors.Is(err, ErrProviderConflict) {
		t.Fatalf("default deletion allowed: %v", err)
	}
	if err = DeleteProvider(ctx, db, first); err != nil {
		t.Fatal(err)
	}
	if _, err = GetProvider(ctx, db, first); !errors.Is(err, ErrProviderNotFound) {
		t.Fatalf("deleted provider found: %v", err)
	}
	if err = DeleteProvider(ctx, db, second); err != nil {
		t.Fatal(err)
	}
	id, err := s.SaveProvider(ctx, db, "ws", "", ProviderInput{Name: "Capture", SMTPConfig: SMTPConfig{Type: "test", From: "a@example.test", RatePerSecond: 10}})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.TestProvider(ctx, db, "ws", id); err != nil {
		t.Fatal(err)
	}
	view, err := GetProvider(ctx, db, id)
	if err != nil || view.Config.Type != "test" || view.Config.From != "a@example.test" {
		t.Fatalf("test provider: %+v %v", view, err)
	}
	before, err := ListProviders(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.CheckProvider(ctx, db, "ws", "", ProviderInput{Name: "Draft", SMTPConfig: SMTPConfig{Type: "test", From: "draft@example.test", RatePerSecond: 10}}); err != nil {
		t.Fatal(err)
	}
	if err = s.CheckProvider(ctx, db, "ws", id, ProviderInput{Name: "Capture", SMTPConfig: SMTPConfig{Type: "test", From: "a@example.test", RatePerSecond: 10}}); err != nil {
		t.Fatal(err)
	}
	after, err := ListProviders(ctx, db)
	if err != nil || len(after) != len(before) {
		t.Fatalf("check persisted a provider: %d -> %d %v", len(before), len(after), err)
	}
}
