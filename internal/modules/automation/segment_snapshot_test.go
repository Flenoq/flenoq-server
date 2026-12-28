package automation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSegmentSnapshotAuthorizationPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_snapshot_%d", time.Now().UnixNano())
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
	if _, e = db.Exec(ctx, `CREATE SCHEMA test_auth;
 CREATE TABLE test_auth.workspaces(id uuid,tenant_id uuid,state text);
 CREATE TABLE test_auth.workspace_api_keys(tenant_id uuid,workspace_id uuid,secret_hash bytea,permissions text[],revoked_at timestamptz);`); e != nil {
		t.Fatal(e)
	}
	sc, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	sc.ConnConfig.Database = name
	sc.ConnConfig.RuntimeParams["search_path"] = "test_auth,public"
	sys, e := pgxpool.NewWithConfig(ctx, sc)
	if e != nil {
		t.Fatal(e)
	}
	defer sys.Close()
	tenant := "11111111-1111-1111-1111-111111111111"
	ws := "22222222-2222-2222-2222-222222222222"
	if _, e = sys.Exec(ctx, "INSERT INTO workspaces VALUES($1,$2,'active')", ws, tenant); e != nil {
		t.Fatal(e)
	}
	for _, k := range []struct {
		token string
		perms []string
	}{
		{"restricted", []string{"automations:write", "contacts:read", "segments:read"}},
		{"full", []string{"automations:write", "contacts:read", "segments:read", "analytics:read"}},
	} {
		hash := sha256.Sum256([]byte(k.token))
		if _, e = sys.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,secret_hash,permissions) VALUES($1,$2,$3,$4)", tenant, ws, hash[:], k.perms); e != nil {
			t.Fatal(e)
		}
	}
	var a, b, seg string
	if e = db.QueryRow(ctx, "INSERT INTO contacts(email) VALUES('a@example.test') RETURNING id").Scan(&a); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "INSERT INTO contacts(email) VALUES('b@example.test') RETURNING id").Scan(&b); e != nil {
		t.Fatal(e)
	}
	rule := segmentrules.Rule{Field: "web_conversion", Op: "exists", Event: "purchase", WithinDays: 30}
	raw, _ := json.Marshal(rule)
	if e = db.QueryRow(ctx, "INSERT INTO contact_segments(name,rules) VALUES('segment',$1) RETURNING id", raw).Scan(&seg); e != nil {
		t.Fatal(e)
	}
	d := Definition{Name: "Flow", Trigger: Trigger{Kind: "segment", Name: seg, Mode: "once"}, Start: "end", Nodes: map[string]Node{"end": {Type: "stop"}}}
	def, _ := json.Marshal(d)
	svc := Service{Access: &workspaceaccess.Service{System: sys}}
	makeReq := func(token string, body string, flow string) *http.Request {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.SetPathValue("tenant", tenant)
		r.SetPathValue("workspace", ws)
		r.SetPathValue("flow", flow)
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	w := httptest.NewRecorder()
	svc.save(w, makeReq("restricted", string(def), ""), db, ws)
	if w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	svc.save(w, makeReq("full", string(def), ""), db, ws)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var saved struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &saved) != nil || saved.ID == "" {
		t.Fatal("missing flow id")
	}
	// Replacing the live segment with a less privileged rule must not downgrade
	// the permission required to activate its already-authorized snapshot.
	if _, e = db.Exec(ctx, `UPDATE contact_segments SET rules='{"field":"email","op":"eq","value":"b@example.test"}' WHERE id=$1`, seg); e != nil {
		t.Fatal(e)
	}
	w = httptest.NewRecorder()
	svc.resume(w, makeReq("restricted", "", saved.ID), db, ws)
	if w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	svc.resume(w, makeReq("full", "", saved.ID), db, ws)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	// Establish the silent baseline before accepting new signals.
	if e = svc.Tick(ctx, db, ws); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO web_analytics_events(session_hash,contact_id,kind,path,goal,dedupe_key) VALUES('x',$1,'conversion','/checkout','purchase','x')`, a); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO contact_business_events(contact_id,name,request_hash) VALUES($1,'signal','x')", a); e != nil {
		t.Fatal(e)
	}
	if e = svc.Tick(ctx, db, ws); e != nil {
		t.Fatal(e)
	}
	var got string
	if e = db.QueryRow(ctx, "SELECT contact_id::text FROM automation_runs WHERE flow_id=$1", saved.ID).Scan(&got); e != nil || got != a {
		t.Fatal(got, e)
	}
	// A time-only transition must be detected without a new contact signal.
	timeRule := segmentrules.Rule{Field: "web_conversion", Op: "not_exists", Event: "purchase", WithinDays: 30}
	timeRaw, _ := json.Marshal(timeRule)
	if _, e = db.Exec(ctx, "UPDATE contact_segments SET rules=$2 WHERE id=$1", seg, timeRaw); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO contacts(email) SELECT 'batch'||n||'@example.test' FROM generate_series(1,105) n"); e != nil {
		t.Fatal(e)
	}
	w = httptest.NewRecorder()
	svc.save(w, makeReq("full", string(def), ""), db, ws)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var timed struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &timed) != nil || timed.ID == "" {
		t.Fatal("missing timed flow")
	}
	w = httptest.NewRecorder()
	svc.resume(w, makeReq("full", "", timed.ID), db, ws)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if ok, err := svc.sweep(ctx, db); err != nil || !ok {
		t.Fatal(ok, err)
	}
	var cursor *string
	var ready *time.Time
	if e = db.QueryRow(ctx, "SELECT cursor_id::text,ready_at FROM automation_segment_sweeps WHERE flow_id=$1", timed.ID).Scan(&cursor, &ready); e != nil || cursor == nil || ready != nil {
		t.Fatal(cursor, ready, e)
	}
	if ok, err := svc.sweep(ctx, db); err != nil || !ok {
		t.Fatal(ok, err)
	}
	var count int
	if e = db.QueryRow(ctx, "SELECT count(*) FROM automation_runs WHERE flow_id=$1", timed.ID).Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
	if _, e = db.Exec(ctx, "UPDATE web_analytics_events SET occurred_at=now()-interval '31 days' WHERE contact_id=$1", a); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "UPDATE automation_segment_sweeps SET next_at=now() WHERE flow_id=$1", timed.ID); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := svc.sweep(ctx, db); errs <- err }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Complete the second page and verify only the transition produced a run.
	if _, err := svc.sweep(ctx, db); err != nil {
		t.Fatal(err)
	}
	if e = db.QueryRow(ctx, "SELECT count(*),coalesce(min(contact_id::text),'') FROM automation_runs WHERE flow_id=$1", timed.ID).Scan(&count, &got); e != nil || count != 1 || got != a {
		t.Fatal(count, got, e)
	}
	if _, e = db.Exec(ctx, "UPDATE automation_segment_sweeps SET next_at=now() WHERE flow_id=$1", timed.ID); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if _, err := svc.sweep(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if e = db.QueryRow(ctx, "SELECT count(*) FROM automation_runs WHERE flow_id=$1", timed.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal(count, e)
	}
}
