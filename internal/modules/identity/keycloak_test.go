package identity

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Requires an isolated Keycloak realm and disposable PostgreSQL.
func TestKeycloakLogin(t *testing.T) {
	issuer, dsn := os.Getenv("TEST_KEYCLOAK_ISSUER"), os.Getenv("TEST_DATABASE_URL")
	if issuer == "" || dsn == "" {
		t.Skip("requires Keycloak and disposable PostgreSQL")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("database unavailable")
	}
	if err = database.Migrate(ctx, conn, "system"); err != nil {
		t.Fatal(err)
	}
	conn.Close(ctx)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	svc, err := New(ctx, pool, vault, issuer, "flenoq-test", "", "https://example.test/auth/callback")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	login := httptest.NewRecorder()
	mux.ServeHTTP(login, httptest.NewRequest("GET", "/auth/login", nil))
	if login.Code != 302 {
		t.Fatal("login failed")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	page, err := client.Get(login.Header().Get("Location"))
	if err != nil {
		t.Fatal("authorization failed")
	}
	data, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil || page.StatusCode != 200 {
		t.Fatal("login page unavailable")
	}
	match := regexp.MustCompile(`<form[^>]*action="([^"]+)"`).FindStringSubmatch(string(data))
	if len(match) < 2 {
		t.Fatal("login form missing")
	}
	form := url.Values{"username": {os.Getenv("TEST_KEYCLOAK_USER")}, "password": {os.Getenv("TEST_KEYCLOAK_PASSWORD")}}
	action := html.UnescapeString(match[1])
	issuerURL, parseErr := url.Parse(issuer)
	actionURL, actionErr := url.Parse(action)
	if parseErr != nil || actionErr != nil || (issuerURL.Hostname() != "localhost" && issuerURL.Hostname() != "127.0.0.1") || actionURL.Host != issuerURL.Host {
		t.Fatal("test requires a loopback issuer")
	}
	request, err := http.NewRequest("POST", action, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal("invalid form action")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	origin, _ := url.Parse(issuer)
	request.Header.Set("Origin", origin.Scheme+"://"+origin.Host)
	request.Header.Set("Referer", login.Header().Get("Location"))
	// Local Keycloak dev mode may set Secure cookies over HTTP. The test
	// explicitly forwards them only to the same loopback issuer.
	for _, c := range page.Cookies() {
		request.AddCookie(c)
	}
	direct := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	result, err := direct.Do(request)
	if err != nil {
		t.Fatal("authentication failed")
	}
	if result.StatusCode != 302 {
		body, _ := io.ReadAll(result.Body)
		title := regexp.MustCompile(`<title>([^<]*)</title>`).FindStringSubmatch(string(body))
		feedback := regexp.MustCompile(`class="kc-feedback-text"[^>]*>([^<]*)`).FindStringSubmatch(string(body))
		t.Logf("page title %v feedback %v", title, feedback)
		for _, phrase := range []string{"Invalid username or password", "Cookie not found", "expired", "Invalid parameter", "HTTPS required", "Invalid request", "Invalid authenticator", "We are sorry", "Please log in again", "Invalid user credentials"} {
			if strings.Contains(strings.ToLower(string(body)), strings.ToLower(phrase)) {
				t.Log("diagnostic:", phrase)
			}
		}
	}
	result.Body.Close()
	if result.StatusCode != 302 {
		t.Fatalf("authentication status %d", result.StatusCode)
	}
	location, err := url.Parse(result.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(location.String(), "https://example.test/auth/callback") {
		t.Fatal("invalid callback")
	}
	req := httptest.NewRequest("GET", location.String(), nil)
	req.AddCookie(login.Result().Cookies()[0])
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 204 {
		t.Fatalf("callback status %d", rec.Code)
	}
}
