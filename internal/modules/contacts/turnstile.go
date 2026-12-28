package contacts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var turnstileKey = regexp.MustCompile(`^[A-Za-z0-9_-]{10,200}$`)
var hostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validTurnstileHost(host string) bool {
	if len(host) > 253 || host == "" || strings.ToLower(host) != host || strings.ContainsAny(host, "/:* ") {
		return false
	}
	if host == "localhost" {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

type turnstileSettings struct {
	SiteKey  string `json:"site_key"`
	Hostname string `json:"hostname"`
	Enabled  bool   `json:"enabled"`
}

func (s *Service) registerTurnstile(m *http.ServeMux, p string) {
	m.HandleFunc("GET "+p+"/integrations/turnstile", s.route("integrations:manage", false, s.getTurnstile))
	m.HandleFunc("PUT "+p+"/integrations/turnstile", s.route("integrations:manage", true, s.putTurnstile))
	m.HandleFunc("DELETE "+p+"/integrations/turnstile", s.route("integrations:manage", true, s.deleteTurnstile))
	m.HandleFunc("GET /v1/public/workspaces/{workspace}/turnstile", s.public(s.publicTurnstile))
}
func readTurnstile(ctx context.Context, db *pgxpool.Pool) (turnstileSettings, []byte, error) {
	var cfg turnstileSettings
	var secret []byte
	e := db.QueryRow(ctx, "SELECT site_key,hostname,enabled,secret FROM turnstile_settings WHERE singleton").Scan(&cfg.SiteKey, &cfg.Hostname, &cfg.Enabled, &secret)
	if errors.Is(e, pgx.ErrNoRows) {
		return cfg, nil, nil
	}
	return cfg, secret, e
}
func (s *Service) getTurnstile(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	cfg, _, e := readTurnstile(r.Context(), db)
	if e != nil {
		result(w, nil, e)
		return
	}
	result(w, cfg, nil)
}
func (s *Service) publicTurnstile(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	cfg, _, e := readTurnstile(r.Context(), db)
	if e != nil {
		result(w, nil, e)
		return
	}
	// The site key is public; neither the secret nor the configured hostname is returned.
	result(w, map[string]any{"enabled": cfg.Enabled, "site_key": cfg.SiteKey, "actions": map[string]string{"subscribe": "flenooq_subscribe", "preferences": "flenooq_preferences"}}, nil)
}
func (s *Service) putTurnstile(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var in struct {
		turnstileSettings
		Secret string `json:"secret"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !turnstileKey.MatchString(in.SiteKey) || !validTurnstileHost(in.Hostname) || len(in.Secret) < 16 || len(in.Secret) > 256 || strings.ContainsAny(in.Secret, "\r\n") {
		http.Error(w, "invalid configuration", 400)
		return
	}
	sealed, e := s.Vault.Seal([]byte(in.Secret), "turnstile:"+ws)
	if e != nil {
		result(w, nil, e)
		return
	}
	_, e = db.Exec(r.Context(), `INSERT INTO turnstile_settings(singleton,site_key,hostname,secret,enabled) VALUES(true,$1,$2,$3,$4)
 ON CONFLICT(singleton) DO UPDATE SET site_key=EXCLUDED.site_key,hostname=EXCLUDED.hostname,secret=EXCLUDED.secret,enabled=EXCLUDED.enabled`, in.SiteKey, in.Hostname, sealed, in.Enabled)
	if e != nil {
		result(w, nil, e)
		return
	}
	result(w, in.turnstileSettings, nil)
}
func (s *Service) deleteTurnstile(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	_, e := db.Exec(r.Context(), "DELETE FROM turnstile_settings WHERE singleton")
	if e != nil {
		result(w, nil, e)
		return
	}
	w.WriteHeader(204)
}

// verifySiteverify uses a fixed endpoint, no redirects and no caller-controlled
// destination. No IP, email, token or provider error body is logged.
func verifySiteverify(ctx context.Context, client *http.Client, secret, token, hostname, action string) (bool, error) {
	form := url.Values{"secret": {secret}, "response": {token}}
	req, e := http.NewRequestWithContext(ctx, "POST", "https://challenges.cloudflare.com/turnstile/v0/siteverify", strings.NewReader(form.Encode()))
	if e != nil {
		return false, e
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, e := client.Do(req)
	if e != nil {
		return false, errors.New("verification unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return false, errors.New("verification unavailable")
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 8193))
	if e != nil || len(data) > 8192 {
		return false, errors.New("verification unavailable")
	}
	var out struct {
		Success  bool   `json:"success"`
		Hostname string `json:"hostname"`
		Action   string `json:"action"`
	}
	if json.Unmarshal(data, &out) != nil {
		return false, errors.New("verification unavailable")
	}
	return out.Success && out.Hostname == hostname && out.Action == action, nil
}

var turnstileClient = func() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return &http.Client{Transport: t, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}()

func (s *Service) verifyTurnstile(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws, token, action string) bool {
	cfg, blob, e := readTurnstile(r.Context(), db)
	if e != nil {
		http.Error(w, "verification unavailable", 503)
		return false
	}
	if !cfg.Enabled {
		return true
	}
	// Rate-limit before calling the external verification service. Trust only
	// RemoteAddr, never client-supplied forwarding headers.
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		host = "unknown"
	}
	tx, e := db.Begin(r.Context())
	if e != nil {
		http.Error(w, "verification unavailable", 503)
		return false
	}
	defer tx.Rollback(context.Background())
	for i, key := range []string{"workspace", "remote:" + host} {
		bucket := s.Vault.Fingerprints("turnstile-rate:"+ws, key)[0]
		var attempts int
		e = tx.QueryRow(r.Context(), `INSERT INTO contact_rate_limits(bucket,window_start,attempts) VALUES($1,now(),1)
   ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN contact_rate_limits.window_start<now()-interval '1 minute' THEN 1 ELSE contact_rate_limits.attempts+1 END,
   window_start=CASE WHEN contact_rate_limits.window_start<now()-interval '1 minute' THEN now() ELSE contact_rate_limits.window_start END RETURNING attempts`, bucket).Scan(&attempts)
		if e != nil {
			http.Error(w, "verification unavailable", 503)
			return false
		}
		limit := 300
		if i == 1 {
			limit = 60
		}
		if attempts > limit {
			_ = tx.Commit(r.Context())
			http.Error(w, "rate limited", 429)
			return false
		}
	}
	if e = tx.Commit(r.Context()); e != nil {
		http.Error(w, "verification unavailable", 503)
		return false
	}
	if token == "" || len(token) > 2048 {
		http.Error(w, "verification required", 403)
		return false
	}
	secret, e := s.Vault.Open(blob, "turnstile:"+ws)
	if e != nil {
		http.Error(w, "verification unavailable", 503)
		return false
	}
	ok, e := verifySiteverify(r.Context(), turnstileClient, string(secret), token, cfg.Hostname, action)
	if e != nil {
		http.Error(w, "verification unavailable", 503)
		return false
	}
	if !ok {
		http.Error(w, "verification failed", 403)
		return false
	}
	return true
}
