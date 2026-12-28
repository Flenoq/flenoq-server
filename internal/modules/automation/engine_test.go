package automation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestValidateGraph(t *testing.T) {
	d := Definition{Name: "Welcome", Trigger: Trigger{Kind: "event", Name: "purchase", Mode: "once"}, Start: "wait", Nodes: map[string]Node{"wait": {Type: "wait", Seconds: 30, Next: "end"}, "end": {Type: "stop"}}}
	if _, e := validate(&d); e != nil {
		t.Fatal(e)
	}
	d.Nodes["wait"] = Node{Type: "wait", Seconds: 30, Next: "wait"}
	if _, e := validate(&d); e == nil {
		t.Fatal("cycle accepted")
	}
	d.Nodes["wait"] = Node{Type: "wait", Seconds: 30, Next: "end", Webhook: "unexpected"}
	if _, e := validate(&d); e == nil {
		t.Fatal("irrelevant field accepted")
	}
	if stepUUID("run", "node") != stepUUID("run", "node") || stepUUID("run", "node") == stepUUID("run", "other") {
		t.Fatal("unstable step id")
	}
}
func TestPostgresDurability(t *testing.T) {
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
	name := fmt.Sprintf("flq_auto_%d", time.Now().UnixNano())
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
	var contact, list, flow string
	if e = db.QueryRow(ctx, "INSERT INTO contacts(email) VALUES('a@example.test') RETURNING id").Scan(&contact); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "INSERT INTO contact_lists(name) VALUES('news') RETURNING id").Scan(&list); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "INSERT INTO automation_flows(name,state) VALUES('Welcome','active') RETURNING id").Scan(&flow); e != nil {
		t.Fatal(e)
	}
	def := Definition{ExitOnReply: true, Name: "Welcome", Trigger: Trigger{Kind: "event", Name: "purchase", Mode: "once"}, Start: "wait", Nodes: map[string]Node{"wait": {Type: "wait", Seconds: 60, Next: "list"}, "list": {Type: "list", List: list, Action: "unsubscribed", Next: "end"}, "end": {Type: "stop"}}}
	raw, _ := json.Marshal(def)
	if _, e = db.Exec(ctx, "INSERT INTO automation_versions(flow_id,version,definition) VALUES($1,1,$2)", flow, raw); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if _, e = db.Exec(ctx, "INSERT INTO contact_business_events(contact_id,name,request_hash) VALUES($1,'purchase','x')", contact); e != nil {
			t.Fatal(e)
		}
	}
	s := Service{}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- s.Tick(ctx, db, "workspace") }()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	var count int
	var state string
	if e = db.QueryRow(ctx, "SELECT count(*),min(state) FROM automation_runs").Scan(&count, &state); e != nil || count != 1 || state != "waiting" {
		t.Fatal(count, state, e)
	}
	var message string
	if e = db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html) VALUES('reply-test','x','a@example.test','s','h') RETURNING id`).Scan(&message); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "UPDATE automation_steps SET message_id=$1 WHERE node='wait'", message); e != nil {
		t.Fatal(e)
	}
	reply := func(kind, external string) int {
		raw := fmt.Sprintf(`{"message_id":"%s","external_id":"%s","kind":"%s"}`, message, external, kind)
		rec := httptest.NewRecorder()
		s.reply(rec, httptest.NewRequest("POST", "/", strings.NewReader(raw)), db, "")
		return rec.Code
	}
	if code := reply("auto", "auto-1"); code != 204 {
		t.Fatal(code)
	}
	if e = db.QueryRow(ctx, "SELECT state FROM automation_runs").Scan(&state); e != nil || state != "waiting" {
		t.Fatal(state, e)
	}
	if code := reply("human", "human-1"); code != 204 {
		t.Fatal(code)
	}
	if code := reply("human", "human-1"); code != 204 {
		t.Fatal(code)
	}
	if code := reply("bounce", "human-1"); code != 409 {
		t.Fatal(code)
	}
	if e = db.QueryRow(ctx, "SELECT state FROM automation_runs").Scan(&state); e != nil || state != "cancelled" {
		t.Fatal(state, e)
	}
	if _, e = db.Exec(ctx, "UPDATE automation_runs SET state='waiting'"); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "UPDATE automation_runs SET available_at=now()-interval '1 second'"); e != nil {
		t.Fatal(e)
	}
	if e = s.Tick(ctx, db, "workspace"); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "SELECT state FROM automation_runs").Scan(&state); e != nil || state != "completed" {
		t.Fatal(state, e)
	}
	if e = db.QueryRow(ctx, "SELECT count(*) FROM contact_subscriptions WHERE contact_id=$1 AND status='unsubscribed'", contact).Scan(&count); e != nil || count != 1 {
		t.Fatal(count, e)
	}
	if e = s.Tick(ctx, db, "workspace"); e != nil {
		t.Fatal(e)
	}
}
