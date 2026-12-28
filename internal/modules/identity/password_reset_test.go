package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/Flenoq/flenoq-server/internal/platform/systemmail"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func TestPasswordResetPostgres(t *testing.T) {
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
	id, _ := random()
	name := "test_reset_" + fmt.Sprintf("%x", hash(id))[:20]
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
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
	err = database.Migrate(ctx, conn.Conn(), "system")
	conn.Release()
	if err != nil {
		t.Fatal(err)
	}
	var user string
	if err = db.QueryRow(ctx, "INSERT INTO users(issuer,subject) VALUES($1,'reset@example.test') RETURNING id", localIssuer).Scan(&user); err != nil {
		t.Fatal(err)
	}
	ph, _ := bcrypt.GenerateFromPassword([]byte("old test password"), 4)
	if _, err = db.Exec(ctx, "INSERT INTO local_credentials VALUES($1,'reset@example.test',$2)", user, ph); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO sessions(token_hash,user_id,csrf_hash,expires_at) VALUES($1,$2,$3,now()+interval '1 hour')", hash("session"), user, hash("csrf")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FLENOQ_SYSTEM_SMTP_HOST", "localhost")
	t.Setenv("FLENOQ_SYSTEM_SMTP_PORT", "2525")
	t.Setenv("FLENOQ_SYSTEM_SMTP_TLS", "starttls")
	t.Setenv("FLENOQ_SYSTEM_SMTP_FROM", "system@example.test")
	t.Setenv("FLENOQ_SYSTEM_SMTP_USERNAME", "")
	t.Setenv("FLENOQ_SYSTEM_SMTP_PASSWORD", "")
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	mailer, err := systemmail.NewFromEnv(db, vault, "https://example.test")
	if err != nil {
		t.Fatal(err)
	}
	svc := NewLocal(db, vault, "https://example.test")
	svc.SetSystemMail(mailer)
	mux := http.NewServeMux()
	svc.Register(mux)
	call := func(path string, body any, origin string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", path, bytes.NewReader(b))
		r.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}
	if call("/auth/password/forgot", map[string]string{"email": "reset@example.test"}, "https://evil.test").Code != 401 {
		t.Fatal("cross-origin accepted")
	}
	for _, email := range []string{"unknown@example.test", "reset@example.test"} {
		if rec := call("/auth/password/forgot", map[string]string{"email": email}, "https://example.test"); rec.Code != 202 || rec.Body.Len() != 0 {
			t.Fatal("enumeration response differs")
		}
	}
	var job string
	var blob []byte
	if err = db.QueryRow(ctx, "SELECT id,payload_sealed FROM system_mail_jobs").Scan(&job, &blob); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("reset@example.test")) {
		t.Fatal("unencrypted mail")
	}
	plain, err := vault.Open(blob, "system-mail:"+job)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Body string `json:"body"`
	}
	if json.Unmarshal(plain, &payload) != nil {
		t.Fatal("bad mail payload")
	}
	token := strings.Split(strings.Split(payload.Body, "#token=")[1], "\n")[0]
	body := map[string]string{"token": token, "password": "new test password"}
	if rec := call("/auth/password/reset", body, "https://example.test"); rec.Code != 204 {
		t.Fatalf("reset: %d", rec.Code)
	}
	if rec := call("/auth/password/reset", body, "https://example.test"); rec.Code != 401 {
		t.Fatal("token replay accepted")
	}
	var password []byte
	var revoked bool
	if err = db.QueryRow(ctx, "SELECT password_hash FROM local_credentials WHERE user_id=$1", user).Scan(&password); err != nil || bcrypt.CompareHashAndPassword(password, []byte("new test password")) != nil {
		t.Fatal("password not updated")
	}
	if err = db.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM sessions WHERE token_hash=$1", hash("session")).Scan(&revoked); err != nil || !revoked {
		t.Fatal("session not revoked")
	}
}
