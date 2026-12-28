package webanalytics

import (
	"context"
	"encoding/json"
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

func TestEventPrivacy(t *testing.T) {
	cfg := Settings{Enabled: true, Origins: []string{"https://example.test"}, ExcludedPaths: []string{"/private"}, Attribution: "last_touch", WindowDays: 30, Goals: []Goal{{Name: "purchase", Value: 10, Currency: "EUR"}}}
	if !validSettings(cfg) {
		t.Fatal("valid settings rejected")
	}
	id := "12345678-1234-1234-1234-123456789012"
	in := Event{Session: id, EventID: id, Kind: "pageview", URL: "https://example.test/shop?email=secret&utm_campaign=sale", Consent: true}
	path, _, _, _, campaign, ok := parseEvent(in, "https://example.test", cfg)
	if !ok || path != "/shop" || campaign != "sale" {
		t.Fatal(path, campaign, ok)
	}
	for _, change := range []func(*Event){
		func(e *Event) { e.Consent = false }, func(e *Event) { e.URL = "https://evil.test/shop" },
		func(e *Event) { e.URL = "https://example.test/private/page" }, func(e *Event) { e.Kind = "conversion"; e.Goal = "unknown" },
	} {
		bad := in
		change(&bad)
		if _, _, _, _, _, ok = parseEvent(bad, "https://example.test", cfg); ok {
			t.Fatal("accepted invalid", bad)
		}
	}
	vault, _ := secrets.New("a", map[string][]byte{"a": make([]byte, 32)})
	svc := Service{Vault: vault}
	b, _ := json.Marshal(identity{Contact: id, Expires: time.Now().Add(time.Minute).Unix()})
	sealed, _ := vault.Seal(b, "web-identity:workspace-a")
	_ = svc
	_ = sealed
}
func TestPostgresReports(t *testing.T) {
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
	name := fmt.Sprintf("flq_web_%d", time.Now().UnixNano())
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
	svc := Service{}
	req := httptest.NewRequest("PUT", "/", strings.NewReader(`{"enabled":true,"identify_enabled":false,"origins":["https://example.test"],"excluded_paths":[],"attribution":"last_touch","window_days":30,"goals":[{"name":"purchase","value":12,"currency":"EUR"}]}`))
	rec := httptest.NewRecorder()
	svc.putSettings(rec, req, db, "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	_, e = db.Exec(ctx, `INSERT INTO web_analytics_events(session_hash,kind,path,campaign,goal,value,currency,dedupe_key,occurred_at) VALUES
 ('\\x01','pageview','/a','first','',0,'','a',now()-interval '2 hours'),
 ('\\x01','pageview','/b','last','',0,'','b',now()-interval '1 hour'),
 ('\\x01','conversion','/b','','purchase',12,'EUR','c',now()-interval '1 minute')`)
	if e != nil {
		t.Fatal(e)
	}
	rec = httptest.NewRecorder()
	svc.report(rec, httptest.NewRequest("GET", "/?group=campaign", nil), db, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"key":"last"`) || !strings.Contains(rec.Body.String(), `"conversions":1`) {
		t.Fatal(rec.Code, rec.Body.String())
	}
}
