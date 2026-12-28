package segmentrules

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestActivityPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_segment_activity_%d", time.Now().UnixNano())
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
	var a, b, msg string
	if e = db.QueryRow(ctx, "INSERT INTO contacts(email) VALUES('a@example.test') RETURNING id").Scan(&a); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "INSERT INTO contacts(email) VALUES('b@example.test') RETURNING id").Scan(&b); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,campaign_contact_id) VALUES('a','x','a@example.test','s','h',$1) RETURNING id", a).Scan(&msg); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO tracking_tokens(token_hash,message_id,contact_id,kind,expires_at) VALUES('x',$1,$2,'open',now()+interval '1 day')`, msg, a); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO tracking_observations(token_hash) VALUES('x')"); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO delivery_events(message_id,source_id,payload_hash,kind,occurred_at) VALUES($1,'delivered','x','delivered',now())", msg); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO web_analytics_events(session_hash,contact_id,kind,path,goal,dedupe_key,occurred_at) VALUES
 ('x',$1,'pageview','/pricing','','p',now()),('y',$1,'conversion','/pricing','purchase','c',now()),
 ('z',NULL,'pageview','/anonymous','','anon',now()),('z',$2,'pageview','/old','','old',now()-interval '400 days')`, a, b); e != nil {
		t.Fatal(e)
	}
	for _, rule := range []Rule{
		{Field: "email_activity", Op: "exists", Event: "open", WithinDays: 30},
		{Field: "email_activity", Op: "exists", Event: "delivered", WithinDays: 30},
		{Field: "web_pageview", Op: "exists", Event: "/pricing", WithinDays: 30},
		{Field: "web_conversion", Op: "exists", Event: "purchase", WithinDays: 30},
	} {
		sql, args, e := Compile(rule)
		if e != nil {
			t.Fatal(e)
		}
		args = append(args, a, b)
		rows, e := db.Query(ctx, fmt.Sprintf("SELECT c.id FROM contacts c WHERE (%s) AND c.id IN ($%d::uuid,$%d::uuid)", sql, len(args)-1, len(args)), args...)
		if e != nil {
			t.Fatal(e)
		}
		var ids []string
		for rows.Next() {
			var id string
			if e = rows.Scan(&id); e != nil {
				t.Fatal(e)
			}
			ids = append(ids, id)
		}
		rows.Close()
		if len(ids) != 1 || ids[0] != a {
			t.Fatal(rule, ids)
		}
	}
	for _, path := range []string{"/anonymous", "/old"} {
		sql, args, e := Compile(Rule{Field: "web_pageview", Op: "exists", Event: path, WithinDays: 30})
		if e != nil {
			t.Fatal(e)
		}
		var count int
		if e = db.QueryRow(ctx, "SELECT count(*) FROM contacts c WHERE "+sql, args...).Scan(&count); e != nil || count != 0 {
			t.Fatal(path, count, e)
		}
	}
}
