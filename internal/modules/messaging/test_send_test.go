package messaging

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestExplicitTestSendRejectsDelegation(t *testing.T) {
	r := httptest.NewRequest("POST", "/messages/test", nil)
	r.SetPathValue("tenant", "tenant")
	ctx := workspaceaccess.WithDelegatedPrincipal(r.Context(), "actor", "tenant", "workspace", func(string) bool { return true })
	w := httptest.NewRecorder()
	(&Service{}).sendTest(w, r.WithContext(ctx), nil, "workspace")
	if w.Code != http.StatusForbidden {
		t.Fatalf("delegated test: %d", w.Code)
	}
}

func TestExplicitTestSendPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_test_send_%d", time.Now().UnixNano())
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
	if _, err = db.Exec(ctx, "UPDATE workspace_settings SET test_mode=true"); err != nil {
		t.Fatal(err)
	}
	actor := "11111111-1111-1111-1111-111111111111"
	s := Service{}
	call := func(key, body, actor string) int {
		r := httptest.NewRequest("POST", "/messages/test", strings.NewReader(body))
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		s.sendMessage(w, r, db, actor)
		return w.Code
	}
	body := `{"to":"recipient@example.com","subject":"Hello","html":"<p>Hello</p>"}`
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- call("same", body, actor) }()
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusAccepted {
			t.Fatalf("send: %d", code)
		}
	}
	var held, jobs, audits int
	if err = db.QueryRow(ctx, "SELECT count(*) FROM messages WHERE status='held'").Scan(&held); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(ctx, "SELECT count(*) FROM delivery_jobs").Scan(&jobs); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(ctx, "SELECT count(*) FROM workspace_audit WHERE action='test-message-created' AND actor_id=$1", actor).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if held != 1 || jobs != 0 || audits != 1 {
		t.Fatalf("held=%d jobs=%d audits=%d", held, jobs, audits)
	}
	if code := call("same", body, ""); code != 409 {
		t.Fatalf("normal replay: %d", code)
	}
	if code := call("other", `{"to":"recipient@example.com","cc":["other@example.com"],"subject":"Hi","html":"Hi"}`, actor); code != 400 {
		t.Fatalf("cc: %d", code)
	}
	if _, err = db.Exec(ctx, "UPDATE workspace_settings SET test_mode=false"); err != nil {
		t.Fatal(err)
	}
	if code := call("live", body, actor); code != 202 {
		t.Fatalf("live: %d", code)
	}
	if err = db.QueryRow(ctx, "SELECT count(*) FROM delivery_jobs").Scan(&jobs); err != nil || jobs != 1 {
		t.Fatalf("jobs=%d %v", jobs, err)
	}
	var sandbox string
	if err = db.QueryRow(ctx, "INSERT INTO smtp_providers(name,config,secret) VALUES('Sandbox','{}','secret') RETURNING id").Scan(&sandbox); err != nil {
		t.Fatal(err)
	}
	selected := `{"to":"recipient@example.com","subject":"Hello","html":"<p>Hello</p>","provider":"Sandbox"}`
	if code := call("sandbox", selected, ""); code != 202 {
		t.Fatalf("selected: %d", code)
	}
	var pinned string
	if err = db.QueryRow(ctx, "SELECT requested_provider_id FROM messages WHERE idempotency_key='sandbox'").Scan(&pinned); err != nil || pinned != sandbox {
		t.Fatalf("route not pinned: %v", err)
	}
	if code := call("sandbox", body, ""); code != 409 {
		t.Fatalf("changed replay: %d", code)
	}
	if code := call("missing", strings.Replace(selected, "Sandbox", "Missing", 1), ""); code != 400 {
		t.Fatalf("missing provider: %d", code)
	}
	if err = DeleteProvider(ctx, db, sandbox); err != ErrProviderConflict {
		t.Fatalf("deleted pending route: %v", err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO smtp_providers(name,config,secret) VALUES('sandbox','{}','secret')"); err != nil {
		t.Fatal(err)
	}
	if code := call("ambiguous", selected, ""); code != 400 {
		t.Fatalf("ambiguous provider: %d", code)
	}
	// Simulate an out-of-band deletion. A missing explicit route must never
	// fall back to the default provider.
	vault, err := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := vault.Seal(nil, "smtp:workspace")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, `INSERT INTO smtp_providers(name,config,secret,is_default) VALUES('Production',
	 '{"host":"127.0.0.1","port":1,"from":"sender@example.com","tls":"implicit"}',$1,true)`, sealed); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "DELETE FROM smtp_providers WHERE id=$1", sandbox); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "DELETE FROM delivery_jobs WHERE message_id IN (SELECT id FROM messages WHERE idempotency_key<>'sandbox')"); err != nil {
		t.Fatal(err)
	}
	s.Vault = vault
	if err = s.ProcessOne(ctx, db, "workspace"); err != nil {
		t.Fatal(err)
	}
	var status string
	var actual *string
	if err = db.QueryRow(ctx, "SELECT status,provider_id::text FROM messages WHERE idempotency_key='sandbox'").Scan(&status, &actual); err != nil || status != "failed" || actual != nil {
		t.Fatalf("unexpected fallback: status=%s provider=%v error=%v", status, actual, err)
	}
}
