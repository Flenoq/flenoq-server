package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func TestTOTP(t *testing.T) {
	secret := []byte("12345678901234567890")
	if code := totpCode(secret, 1); code != "287082" {
		t.Fatalf("RFC vector: %s", code)
	}
	now := time.Unix(60, 0)
	code := totpCode(secret, 2)
	if _, ok := verifyTOTP(secret, code, 1, now); !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := verifyTOTP(secret, code, 2, now); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := verifyTOTP(secret, "00000", 0, now); ok {
		t.Fatal("invalid code accepted")
	}
}

func TestLocalMFAPostgres(t *testing.T) {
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
	name := "test_mfa_" + fmt.Sprintf("%x", hash(id))[:20]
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
	pw := []byte("long test password")
	ph, err := bcrypt.GenerateFromPassword(pw, 4)
	if err != nil {
		t.Fatal(err)
	}
	var user string
	if err = db.QueryRow(ctx, "INSERT INTO users(issuer,subject) VALUES($1,$2) RETURNING id", localIssuer, "mfa@example.test").Scan(&user); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO local_credentials(user_id,email,password_hash) VALUES($1,$2,$3)", user, "mfa@example.test", ph); err != nil {
		t.Fatal(err)
	}
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	svc := NewLocal(db, vault, "https://example.test")
	mux := http.NewServeMux()
	svc.Register(mux)
	call := func(path string, body any, cookies []*http.Cookie, csrf, origin string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", path, bytes.NewReader(b))
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", csrf)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	find := func(rec *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range rec.Result().Cookies() {
			if c.Name == name {
				return c
			}
		}
		return nil
	}
	origin := "https://example.test"
	login := map[string]string{"email": "mfa@example.test", "password": string(pw)}
	rec := call("/auth/local", login, nil, "", origin)
	if rec.Code != 204 {
		t.Fatalf("initial login %d", rec.Code)
	}
	sess := find(rec, "__Host-flenoq-session")
	csrf := find(rec, "__Host-flenoq-csrf")
	if sess == nil || csrf == nil {
		t.Fatal("missing session")
	}
	cookies := []*http.Cookie{sess}
	if call("/auth/mfa/enroll", map[string]string{"password": string(pw)}, cookies, "", origin).Code != 401 {
		t.Fatal("missing CSRF accepted")
	}
	if call("/auth/mfa/enroll", map[string]string{"password": string(pw)}, cookies, csrf.Value, "https://evil.test").Code != 401 {
		t.Fatal("foreign origin accepted")
	}
	rec = call("/auth/mfa/enroll", map[string]string{"password": string(pw)}, cookies, csrf.Value, origin)
	if rec.Code != 200 {
		t.Fatalf("enroll %d", rec.Code)
	}
	var enroll struct {
		Secret string `json:"secret"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &enroll) != nil {
		t.Fatal("invalid enroll")
	}
	secret, err := totpEncoding.DecodeString(enroll.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := totpCode(secret, time.Now().Unix()/30)
	rec = call("/auth/mfa/confirm", map[string]string{"code": code}, cookies, csrf.Value, origin)
	if rec.Code != 200 {
		t.Fatalf("confirm %d", rec.Code)
	}
	var conf struct {
		Codes []string `json:"recovery_codes"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &conf) != nil || len(conf.Codes) != 10 {
		t.Fatal("missing recovery codes")
	}
	rec = call("/auth/local", login, nil, "", origin)
	if rec.Code != 202 || find(rec, "__Host-flenoq-session") != nil {
		t.Fatal("MFA bypass")
	}
	challenge := find(rec, "__Host-flenoq-mfa")
	if challenge == nil {
		t.Fatal("missing challenge")
	}
	if call("/auth/mfa/verify", map[string]string{"code": code}, []*http.Cookie{challenge}, "", origin).Code != 401 {
		t.Fatal("replayed TOTP accepted")
	}
	rec = call("/auth/mfa/verify", map[string]string{"code": conf.Codes[0]}, []*http.Cookie{challenge}, "", origin)
	if rec.Code != 204 || find(rec, "__Host-flenoq-session") == nil {
		t.Fatalf("recovery failed %d", rec.Code)
	}
	if call("/auth/mfa/verify", map[string]string{"code": conf.Codes[0]}, []*http.Cookie{challenge}, "", origin).Code != 401 {
		t.Fatal("challenge replay accepted")
	}
	rec = call("/auth/local", login, nil, "", origin)
	challenge = find(rec, "__Host-flenoq-mfa")
	if challenge == nil || call("/auth/mfa/verify", map[string]string{"code": conf.Codes[0]}, []*http.Cookie{challenge}, "", origin).Code != 401 {
		t.Fatal("recovery replay accepted")
	}
	if call("/auth/mfa/disable", map[string]string{"password": string(pw), "code": conf.Codes[1]}, cookies, csrf.Value, origin).Code != 204 {
		t.Fatal("disable failed")
	}
}
