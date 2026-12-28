package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRoleMappingValidation(t *testing.T) {
	s := &Service{}
	for _, raw := range []string{
		`[{"external_role":"a","tenant_id":"bad","role":"admin"}]`,
		`[{"external_role":"a","tenant_id":"00000000-0000-0000-0000-000000000001","role":"owner"}]`,
	} {
		if s.SetRoleMappings("groups", raw) == nil {
			t.Fatal("accepted invalid mapping")
		}
	}
	if err := s.SetRoleMappings("groups", `[{"external_role":"a","tenant_id":"00000000-0000-0000-0000-000000000001","role":"admin"}]`); err != nil {
		t.Fatal(err)
	}
}

// Requires an isolated PostgreSQL instance with CREATE DATABASE privileges.
func TestLocalBootstrapPostgres(t *testing.T) {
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
	id, err := random()
	if err != nil {
		t.Fatal(err)
	}
	name := "test_identity_" + fmt.Sprintf("%x", hash(id))[:20]
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = name
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = database.Migrate(ctx, conn, "system"); err != nil {
		t.Fatal(err)
	}
	conn.Close(ctx)
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	svc := NewLocal(pool, vault, "https://example.test")
	token, err := svc.EnsureBootstrap(ctx)
	if err != nil || token == "" {
		t.Fatal("bootstrap initialization failed")
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	call := func(path, origin string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", path, bytes.NewReader(b))
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	callWith := func(path, origin string, body any, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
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
	body := map[string]string{"token": token}
	if call("/auth/bootstrap/token", "https://evil.test", body).Code != 401 ||
		call("/auth/bootstrap/token", "https://example.test", map[string]string{"token": "wrong"}).Code != 401 {
		t.Fatal("invalid origin or token accepted")
	}
	setup := call("/auth/bootstrap/token", "https://example.test", body)
	if setup.Code != 204 {
		t.Fatalf("token: %d", setup.Code)
	}
	setupCookies := setup.Result().Cookies()
	if len(setupCookies) != 1 {
		t.Fatal("missing setup session")
	}
	owner := map[string]string{"email": "owner@example.test", "password": "a long test password"}
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- callWith("/auth/bootstrap/owner", "https://example.test", owner, setupCookies, "").Code
		}()
	}
	wg.Wait()
	close(codes)
	success := 0
	for code := range codes {
		if code == 204 {
			success++
		} else if code != 401 {
			t.Fatalf("owner status %d", code)
		}
	}
	if success != 1 {
		t.Fatalf("owner successes: %d", success)
	}
	if call("/auth/bootstrap/token", "https://example.test", body).Code != 401 {
		t.Fatal("token reused")
	}
	token, err = svc.EnsureBootstrap(ctx)
	if err != nil || token != "" {
		t.Fatal("bootstrap still open")
	}
	auth := call("/auth/local", "https://example.test", owner)
	if auth.Code != 204 {
		t.Fatal("owner login failed")
	}
	authCookies := auth.Result().Cookies()
	var authCSRF string
	for _, c := range authCookies {
		if c.Name == "__Host-flenoq-csrf" {
			authCSRF = c.Value
		}
	}
	if callWith("/auth/bootstrap/tenant", "https://example.test", map[string]string{"name": "Tenant"}, authCookies, "wrong").Code != 401 {
		t.Fatal("missing CSRF accepted")
	}
	if callWith("/auth/bootstrap/tenant", "https://example.test", map[string]string{"name": "Tenant"}, authCookies, authCSRF).Code != 200 {
		t.Fatal("tenant creation failed")
	}
	if callWith("/auth/bootstrap/finish", "https://example.test", map[string]string{"workspace": ""}, authCookies, authCSRF).Code != 204 {
		t.Fatal("skip workspace failed")
	}
	var count int
	if err = pool.QueryRow(ctx, "SELECT count(*) FROM workspaces").Scan(&count); err != nil || count != 0 {
		t.Fatal("workspace created when skipped")
	}
	login := map[string]string{"email": "owner@example.test", "password": "a long test password"}
	rec := call("/auth/local", "https://example.test", login)
	if rec.Code != 204 || len(rec.Result().Cookies()) != 2 {
		t.Fatal("local login failed")
	}
	meReq := httptest.NewRequest("GET", "/v1/me", nil)
	for _, c := range rec.Result().Cookies() {
		meReq.AddCookie(c)
	}
	meRec := httptest.NewRecorder()
	mux.ServeHTTP(meRec, meReq)
	var me map[string]any
	if meRec.Code != 200 || json.Unmarshal(meRec.Body.Bytes(), &me) != nil || me["email"] != "owner@example.test" || me["local"] != true {
		t.Fatalf("current user: %d %s", meRec.Code, meRec.Body.String())
	}
	if call("/auth/local", "https://example.test", map[string]string{"email": "owner@example.test", "password": "wrong"}).Code != 401 {
		t.Fatal("bad password accepted")
	}
	change := func(csrf string) int {
		b, _ := json.Marshal(map[string]string{"current": "a long test password", "password": "a different test password"})
		req := httptest.NewRequest("POST", "/auth/password", bytes.NewReader(b))
		req.Header.Set("Origin", "https://example.test")
		req.Header.Set("X-CSRF-Token", csrf)
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, req)
		return out.Code
	}
	var csrf string
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-flenoq-csrf" {
			csrf = c.Value
		}
	}
	if change("wrong") != 401 || change(csrf) != 204 {
		t.Fatal("password change or CSRF check failed")
	}
	if call("/auth/local", "https://example.test", login).Code != 401 {
		t.Fatal("old password accepted")
	}
	if call("/auth/local", "https://example.test", map[string]string{"email": "owner@example.test", "password": "a different test password"}).Code != 204 {
		t.Fatal("new password rejected")
	}
	var user string
	if err = pool.QueryRow(ctx, "SELECT user_id FROM local_credentials WHERE email='owner@example.test'").Scan(&user); err != nil {
		t.Fatal(err)
	}
	linked, err := svc.resolveOIDC(ctx, "https://issuer.test", "subject", &user)
	if err != nil || linked != user {
		t.Fatal("link failed")
	}
	again, err := svc.resolveOIDC(ctx, "https://issuer.test", "subject", nil)
	if err != nil || again != user {
		t.Fatal("linked identity did not retain user")
	}
	other := "00000000-0000-0000-0000-000000000001"
	if _, err = svc.resolveOIDC(ctx, "https://issuer.test", "subject", &other); err == nil {
		t.Fatal("identity takeover accepted")
	}
}
