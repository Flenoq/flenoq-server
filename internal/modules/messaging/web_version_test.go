package messaging

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
)

func TestWebVersionSanitizesUntrustedHTML(t *testing.T) {
	raw := `<html><head><script>alert(1)</script><style>body{background:url(https://evil.example)}</style></head>
 <body><p onclick="alert(1)" style="color:#123456;background-color:url(https://evil.example);font-size:16px">Hello</p>
 <img src="https://evil.example/pixel" onerror="alert(1)"><a href="javascript:alert(1)">bad</a>
 <a href="https://example.com/path">good</a><svg onload="alert(1)"><script>bad</script></svg></body></html>`
	out := sanitizeWebBody(raw)
	for _, bad := range []string{"script", "onclick", "onerror", "javascript", "evil.example", "<svg", "url("} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("unsafe %q: %s", bad, out)
		}
	}
	for _, good := range []string{"Hello", "color:#123456", "font-size:16px", "https://example.com/path"} {
		if !strings.Contains(out, good) {
			t.Errorf("missing %q: %s", good, out)
		}
	}
}
func TestWebVersionCapabilityScope(t *testing.T) {
	vault, err := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	s := Service{Vault: vault}
	token, hash, err := s.newWebToken("workspace-a")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.webTokenHash("workspace-a", token)
	if !ok || string(got) != string(hash) {
		t.Fatal("valid token rejected")
	}
	if _, ok = s.webTokenHash("workspace-b", token); ok {
		t.Fatal("cross-workspace token accepted")
	}
	if _, ok = s.webTokenHash("workspace-a", token+"x"); ok {
		t.Fatal("tampered token accepted")
	}
	if _, ok = verifyTrackingToken(vault, "workspace-a", token); ok {
		t.Fatal("cross-purpose token accepted")
	}
}

func TestWebVersionPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_web_%d", time.Now().UnixNano())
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
	defer conn.Close(ctx)
	if err = database.Migrate(ctx, conn, "workspace"); err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	s := Service{Vault: vault, Origin: "https://mail.example.com"}
	var id string
	if err = conn.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,web_version_requested)
	 VALUES('web-test','x'::bytea,'a@example.com','subject','<p>Hello</p>',true) RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	body, ok, err := s.prepareWebVersion(ctx, tx, "ws", id, "<p>Hello</p>")
	if err != nil || ok || strings.Contains(body, "/web/") {
		t.Fatalf("disabled: %v %v", ok, err)
	}
	if _, err = tx.Exec(ctx, "UPDATE web_version_settings SET enabled=true"); err != nil {
		t.Fatal(err)
	}
	body, ok, err = s.prepareWebVersion(ctx, tx, "ws", id, "<p>Hello</p>")
	if err != nil || !ok || !strings.Contains(body, "https://mail.example.com/web/ws/") {
		t.Fatalf("enabled: %s %v %v", body, ok, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = conn.QueryRow(ctx, "SELECT count(*) FROM web_versions WHERE message_id=$1 AND expires_at>now()", id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("tokens: %d %v", count, err)
	}
}
