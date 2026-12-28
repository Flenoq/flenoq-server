package mcpauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	DB       *pgxpool.Pool
	Identity *identity.Service
	Origin   string
	// HostedRedirects is an exact allowlist; loopback redirects are also accepted.
	HostedRedirects []string
}

var opaquePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func digest(s string) []byte           { h := sha256.Sum256([]byte(s)); return h[:] }
func (s *Service) resource() string    { return s.Origin + "/mcp" }
func (s *Service) cliResource() string { return s.Origin + "/v1" }
func (s *Service) validResource(resource string) bool {
	return resource == s.resource() || resource == s.cliResource()
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, status int, code string) {
	write(w, status, map[string]string{"error": code})
}
func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /.well-known/oauth-protected-resource", publicCORS(s.resourceMetadata))
	m.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", publicCORS(s.resourceMetadata))
	m.HandleFunc("GET /.well-known/oauth-authorization-server", publicCORS(s.metadata))
	m.HandleFunc("POST /auth/oauth/register", publicCORS(s.register))
	m.HandleFunc("GET /auth/oauth/authorize", s.authorize)
	m.HandleFunc("POST /auth/oauth/token", publicCORS(s.token))
	m.HandleFunc("POST /auth/oauth/revoke", publicCORS(s.revoke))
	m.HandleFunc("GET /v1/mcp/consent/{request}", s.consentInfo)
	m.HandleFunc("POST /v1/mcp/consent/{request}", s.consent)
	m.HandleFunc("GET /v1/mcp/connections", s.connections)
	m.HandleFunc("DELETE /v1/mcp/connections/{grant}", s.disconnect)
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server", "/auth/oauth/register", "/auth/oauth/token", "/auth/oauth/revoke"} {
		m.HandleFunc("OPTIONS "+path, publicCORS(func(http.ResponseWriter, *http.Request) {}))
	}

}

// These endpoints never authenticate with cookies. Browser OAuth clients may
// fetch metadata or exchange a PKCE code cross-origin without credentials.
func publicCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}
func (s *Service) rate(ctx context.Context, key string, limit int) bool {
	var n int
	e := s.DB.QueryRow(ctx, `INSERT INTO login_attempts(key_hash,window_start,attempts) VALUES($1,now(),1)
 ON CONFLICT(key_hash) DO UPDATE SET attempts=CASE WHEN login_attempts.window_start<now()-interval '10 minutes'
 THEN 1 ELSE least(login_attempts.attempts+1,1000000) END,
 window_start=CASE WHEN login_attempts.window_start<now()-interval '10 minutes' THEN now() ELSE login_attempts.window_start END
 RETURNING attempts`, digest("mcp-oauth:"+key)).Scan(&n)
	return e == nil && n <= limit
}
func (s *Service) resourceMetadata(w http.ResponseWriter, r *http.Request) {
	write(w, 200, map[string]any{"resource": s.resource(), "authorization_servers": []string{s.Origin}, "scopes_supported": []string{"campaigns:read", "campaigns:write", "messages:read", "test:read", "test:manage", "providers:read", "providers:manage", "templates:read", "templates:write", "contacts:read", "contacts:write", "contacts:erase", "lists:read", "lists:write", "events:read", "events:write", "segments:read", "segments:write", "tracking:read", "tracking:manage", "assets:read", "assets:write", "webhooks:read", "webhooks:manage", "automations:read", "automations:write", "automations:reply", "analytics:read", "analytics:write", "integrations:manage", "audit:read", "retention:manage"}, "bearer_methods_supported": []string{"header"}})
}
func (s *Service) metadata(w http.ResponseWriter, r *http.Request) {
	write(w, 200, map[string]any{"issuer": s.Origin, "authorization_endpoint": s.Origin + "/auth/oauth/authorize",
		"token_endpoint": s.Origin + "/auth/oauth/token", "registration_endpoint": s.Origin + "/auth/oauth/register",
		"revocation_endpoint": s.Origin + "/auth/oauth/revoke", "response_types_supported": []string{"code"},
		"grant_types_supported": []string{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"}, "revocation_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported": []string{"campaigns:read", "campaigns:write", "messages:read", "test:read", "test:manage", "providers:read", "providers:manage", "templates:read", "templates:write", "messages:send", "contacts:read", "contacts:write", "contacts:erase", "lists:read", "lists:write", "events:read", "events:write", "segments:read", "segments:write", "tracking:read", "tracking:manage", "assets:read", "assets:write", "webhooks:read", "webhooks:manage", "automations:read", "automations:write", "automations:reply", "analytics:read", "analytics:write", "integrations:manage", "audit:read", "retention:manage"}, "authorization_response_iss_parameter_supported": true})
}

// Public native client; its redirect is restricted to a loopback callback.
const CLIClientID = "Zyw6AcpXSFAICnNLOGOwp_WhBA_hatNdl2j5CZVozSA"

func validCLIRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "/callback" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && port > 0 && port <= 65535
}
func (s *Service) validRedirect(raw string) bool {
	if len(raw) > 2048 {
		return false
	}
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return false
	}
	host := u.Hostname()
	if u.Scheme == "http" && (host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())) {
		return true
	}
	if u.Scheme != "https" {
		return false
	}
	for _, allowed := range s.HostedRedirects {
		if raw == allowed {
			return true
		}
	}
	return false
}
func extraScope(v string) bool {
	switch v {
	case "audit:read", "retention:manage", "integrations:manage", "assets:read", "assets:write", "webhooks:read", "webhooks:manage", "automations:read", "automations:write", "automations:reply", "analytics:read", "analytics:write":
		return true
	}
	return false
}
func scopes(raw string) ([]string, bool) {
	seen := map[string]bool{}
	for _, v := range strings.Fields(raw) {
		if (!extraScope(v) && v != "campaigns:read" && v != "campaigns:write" && v != "messages:read" && v != "test:read" && v != "test:manage" && v != "providers:read" && v != "providers:manage" && v != "templates:read" && v != "templates:write" && v != "messages:send" && v != "contacts:read" && v != "contacts:write" && v != "contacts:erase" && v != "lists:read" && v != "lists:write" && v != "events:read" && v != "events:write" && v != "segments:read" && v != "segments:write" && v != "tracking:read" && v != "tracking:manage") || seen[v] {
			return nil, false
		}
		seen[v] = true
	}
	if len(seen) == 0 {
		return nil, false
	}
	out := []string{}
	for _, v := range []string{"campaigns:read", "campaigns:write", "messages:read", "test:read", "test:manage", "providers:read", "providers:manage", "templates:read", "templates:write", "messages:send", "contacts:read", "contacts:write", "contacts:erase", "lists:read", "lists:write", "events:read", "events:write", "segments:read", "segments:write", "tracking:read", "tracking:manage", "assets:read", "assets:write", "webhooks:read", "webhooks:manage", "automations:read", "automations:write", "automations:reply", "analytics:read", "analytics:write", "integrations:manage", "audit:read", "retention:manage"} {
		if seen[v] {
			out = append(out, v)
		}
	}
	return out, true
}
func (s *Service) register(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name          string   `json:"client_name"`
		Redirects     []string `json:"redirect_uris"`
		Auth          string   `json:"token_endpoint_auth_method"`
		GrantTypes    []string `json:"grant_types"`
		ResponseTypes []string `json:"response_types"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	if d.Decode(&b) != nil || len(b.Redirects) == 0 || len(b.Redirects) > 5 || len(b.Name) > 100 || (b.Auth != "" && b.Auth != "none") {
		problem(w, 400, "invalid_client_metadata")
		return
	}
	for _, v := range b.Redirects {
		if !s.validRedirect(v) {
			problem(w, 400, "invalid_redirect_uri")
			return
		}
	}
	for _, v := range b.GrantTypes {
		if v != "authorization_code" && v != "refresh_token" {
			problem(w, 400, "invalid_client_metadata")
			return
		}
	}
	for _, v := range b.ResponseTypes {
		if v != "code" {
			problem(w, 400, "invalid_client_metadata")
			return
		}
	}
	if b.Name == "" {
		b.Name = "MCP client"
	}
	id, e := random()
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	// A shared registration budget prevents unbounded anonymous database growth.
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(781345920)"); e != nil {
		problem(w, 500, "server_error")
		return
	}
	var count int
	if e = tx.QueryRow(r.Context(), "SELECT count(*) FROM mcp_oauth_clients WHERE created_at>now()-interval '1 minute'").Scan(&count); e != nil {
		problem(w, 500, "server_error")
		return
	}
	var total int
	if e = tx.QueryRow(r.Context(), "SELECT count(*) FROM mcp_oauth_clients").Scan(&total); e != nil {
		problem(w, 500, "server_error")
		return
	}
	if count >= 30 || total >= 10000 {
		w.Header().Set("Retry-After", "60")
		problem(w, 429, "temporarily_unavailable")
		return
	}
	_, e = tx.Exec(r.Context(), "INSERT INTO mcp_oauth_clients(id,name,redirect_uris) VALUES($1,$2,$3)", id, b.Name, b.Redirects)
	if e != nil || tx.Commit(r.Context()) != nil {
		problem(w, 500, "server_error")
		return
	}
	write(w, 201, map[string]any{"client_id": id, "client_name": b.Name, "redirect_uris": b.Redirects, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}})
}
func (s *Service) authorize(w http.ResponseWriter, r *http.Request) {
	if !s.rate(r.Context(), "authorize", 300) {
		w.Header().Set("Retry-After", "600")
		problem(w, 429, "temporarily_unavailable")
		return
	}
	q := r.URL.Query()
	client, redirect, state, challenge := q.Get("client_id"), q.Get("redirect_uri"), q.Get("state"), q.Get("code_challenge")
	scope, ok := scopes(q.Get("scope"))
	if !ok || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || !opaquePattern.MatchString(challenge) || len(state) < 1 || len(state) > 1024 || !s.validResource(q.Get("resource")) || (q.Get("resource") == s.resource() && strings.Contains(" "+strings.Join(scope, " ")+" ", " messages:send ")) || !opaquePattern.MatchString(client) {
		problem(w, 400, "invalid_request")
		return
	}
	if (q.Get("resource") == s.cliResource()) != (client == CLIClientID) {
		problem(w, 400, "invalid_request")
		return
	}
	var valid bool
	if client == CLIClientID {
		if validCLIRedirect(redirect) {
			_ = s.DB.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM mcp_oauth_clients WHERE id=$1)", client).Scan(&valid)
		}
	} else {
		_ = s.DB.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM mcp_oauth_clients WHERE id=$1 AND $2=ANY(redirect_uris))", client, redirect).Scan(&valid)
	}
	if !valid {
		problem(w, 400, "invalid_request")
		return
	}
	request, e := random()
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	// Expired requests are never usable; bound storage during normal operation.
	_, _ = s.DB.Exec(r.Context(), "DELETE FROM mcp_oauth_requests WHERE expires_at<now()-interval '1 day'")
	_, e = s.DB.Exec(r.Context(), `INSERT INTO mcp_oauth_requests(request_hash,client_id,redirect_uri,resource,scopes,state,challenge,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,now()+interval '10 minutes')`, digest(request), client, redirect, q.Get("resource"), scope, state, challenge)
	if e != nil {
		problem(w, 500, "server_error")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "__Host-flenoq-mcp-return", Value: request, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, "/oauth/consent?request="+request, http.StatusSeeOther)
}
func (s *Service) redirectResult(w http.ResponseWriter, r *http.Request, uri, state, key, value string) {
	u, _ := url.Parse(uri)
	q := u.Query()
	q.Set("state", state)
	q.Set("iss", s.Origin)
	q.Set(key, value)
	u.RawQuery = q.Encode()
	http.SetCookie(w, &http.Cookie{Name: "__Host-flenoq-mcp-return", Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	write(w, 200, map[string]string{"redirect_uri": u.String()})
}
