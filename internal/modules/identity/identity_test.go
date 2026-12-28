package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Uses a disposable database and a local OIDC provider, not a production issuer.
func TestOIDCPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("connection failed")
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
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	var issuer, nonce, challenge string
	badNonce := false
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}})
		case "/token":
			_ = r.ParseForm()
			h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if enc(h[:]) != challenge {
				http.Error(w, "invalid verifier", 400)
				return
			}
			n := nonce
			if badNonce {
				n = "invalid"
			}
			header := enc([]byte(`{"alg":"RS256","kid":"test"}`))
			claims, _ := json.Marshal(map[string]any{"iss": issuer, "sub": "subject", "aud": "client", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "nonce": n, "groups": []string{"operator"}})
			input := header + "." + enc(claims)
			digest := sha256.Sum256([]byte(input))
			sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if e != nil {
				t.Error(e)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "unused", "token_type": "Bearer", "id_token": input + "." + enc(sig)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	issuer = provider.URL
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	svc, err := New(ctx, pool, vault, issuer, "client", "", "https://example.test/auth/callback")
	if err != nil {
		t.Fatal(err)
	}
	var mappedTenant string
	if err = pool.QueryRow(ctx, "INSERT INTO tenants(name) VALUES('OIDC mapping test') RETURNING id").Scan(&mappedTenant); err != nil {
		t.Fatal(err)
	}
	if err = svc.SetRoleMappings("groups", fmt.Sprintf(`[{"external_role":"operator","tenant_id":"%s","role":"admin"}]`, mappedTenant)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	login := func() (*http.Cookie, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", "/auth/login", nil))
		if rec.Code != 302 {
			t.Fatalf("login %d", rec.Code)
		}
		u, e := url.Parse(rec.Header().Get("Location"))
		if e != nil {
			t.Fatal(e)
		}
		q := u.Query()
		nonce = q.Get("nonce")
		challenge = q.Get("code_challenge")
		if q.Get("code_challenge_method") != "S256" || nonce == "" {
			t.Fatal("missing PKCE or nonce")
		}
		return rec.Result().Cookies()[0], q.Get("state")
	}
	callback := func(c *http.Cookie, state string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", fmt.Sprintf("/auth/callback?code=code&state=%s", url.QueryEscape(state)), nil)
		req.AddCookie(c)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	flow, state := login()
	if callback(flow, "wrong").Code != 401 {
		t.Fatal("invalid state accepted")
	}
	result := callback(flow, state)
	if result.Code != 204 {
		t.Fatalf("callback %d %s", result.Code, result.Body.String())
	}
	var mapped bool
	if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM effective_tenant_memberships m
 JOIN users u ON u.id=m.user_id WHERE m.tenant_id=$1 AND m.role='admin' AND u.issuer=$2 AND u.subject='subject')`, mappedTenant, issuer).Scan(&mapped); err != nil || !mapped {
		t.Fatal("scoped role mapping failed", err)
	}
	if callback(flow, state).Code != 401 {
		t.Fatal("replayed state accepted")
	}
	var session, csrf *http.Cookie
	for _, c := range result.Result().Cookies() {
		if strings.HasSuffix(c.Name, "-session") {
			session = c
		}
		if strings.HasSuffix(c.Name, "-csrf") {
			csrf = c
		}
	}
	if session == nil || csrf == nil || !session.HttpOnly || !session.Secure {
		t.Fatal("invalid cookies")
	}
	logout := func(token string) int {
		req := httptest.NewRequest("POST", "/auth/logout", nil)
		req.AddCookie(session)
		req.Header.Set("X-CSRF-Token", token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	if logout("wrong") != 401 || logout(csrf.Value) != 204 || logout(csrf.Value) != 401 {
		t.Fatal("csrf or revocation failed")
	}
	svc.SetOrigin("https://example.test")
	for _, tc := range []struct{ cookie, location string }{
		{strings.Repeat("a", 43), "/oauth/consent?request=" + strings.Repeat("a", 43)},
		{"https://evil.example", "/"},
	} {
		flow, state := login()
		req := httptest.NewRequest("GET", fmt.Sprintf("/auth/callback?code=code&state=%s", url.QueryEscape(state)), nil)
		req.AddCookie(flow)
		req.AddCookie(&http.Cookie{Name: "__Host-flenoq-mcp-return", Value: tc.cookie})
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != 303 || rec.Header().Get("Location") != tc.location {
			t.Fatalf("unexpected OIDC return: %d %s", rec.Code, rec.Header().Get("Location"))
		}
	}
	badNonce = true
	flow, state = login()
	if callback(flow, state).Code != 401 {
		t.Fatal("invalid nonce accepted")
	}
}
