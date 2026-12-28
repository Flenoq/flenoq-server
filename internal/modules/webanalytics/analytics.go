package webanalytics

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5/pgxpool"
)

var idPattern = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
var namePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`)
var currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
var botPattern = regexp.MustCompile(`(?i)(bot|crawler|spider|slurp|headless|curl/|wget/|python-requests)`)
var errInvalid = errors.New("invalid input")

type Service struct {
	Access *workspaceaccess.Service
	Vault  *secrets.Vault
}
type Goal struct {
	Name     string  `json:"name"`
	Value    float64 `json:"value"`
	Currency string  `json:"currency"`
}
type Settings struct {
	Enabled         bool     `json:"enabled"`
	IdentifyEnabled bool     `json:"identify_enabled"`
	Origins         []string `json:"origins"`
	ExcludedPaths   []string `json:"excluded_paths"`
	Attribution     string   `json:"attribution"`
	WindowDays      int      `json:"window_days"`
	Goals           []Goal   `json:"goals"`
}

func validOrigin(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" || strings.ToLower(u.Host) != u.Host {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))
}
func validSettings(s Settings) bool {
	if len(s.Origins) > 50 || len(s.ExcludedPaths) > 50 || len(s.Goals) > 100 || s.WindowDays < 1 || s.WindowDays > 90 || (s.Attribution != "first_touch" && s.Attribution != "last_touch") || (s.Enabled && len(s.Origins) == 0) {
		return false
	}
	seen := map[string]bool{}
	for _, o := range s.Origins {
		if !validOrigin(o) || seen[o] || len(o) > 255 {
			return false
		}
		seen[o] = true
	}
	for _, p := range s.ExcludedPaths {
		if !strings.HasPrefix(p, "/") || len(p) > 256 || strings.ContainsAny(p, "?#\r\n") {
			return false
		}
	}
	seen = map[string]bool{}
	for _, g := range s.Goals {
		if !namePattern.MatchString(g.Name) || g.Value < 0 || g.Value > 1e12 || (g.Currency != "" && !currencyPattern.MatchString(g.Currency)) || seen[g.Name] {
			return false
		}
		seen[g.Name] = true
	}
	return true
}
func settings(ctx context.Context, db *pgxpool.Pool) (Settings, error) {
	var s Settings
	e := db.QueryRow(ctx, `SELECT enabled,identify_enabled,origins,excluded_paths,attribution,window_days FROM web_analytics_settings WHERE singleton`).Scan(&s.Enabled, &s.IdentifyEnabled, &s.Origins, &s.ExcludedPaths, &s.Attribution, &s.WindowDays)
	if e != nil {
		return s, e
	}
	rows, e := db.Query(ctx, "SELECT name,value::float8,currency FROM web_analytics_goals ORDER BY name")
	if e != nil {
		return s, e
	}
	defer rows.Close()
	s.Goals = []Goal{}
	for rows.Next() {
		var g Goal
		if e = rows.Scan(&g.Name, &g.Value, &g.Currency); e != nil {
			return s, e
		}
		s.Goals = append(s.Goals, g)
	}
	return s, rows.Err()
}
func (s *Service) route(permission string, mutate bool, fn func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
		if !idPattern.MatchString(tenant) || !idPattern.MatchString(ws) {
			http.NotFound(w, r)
			return
		}
		db, release, e := s.Access.Acquire(r, tenant, ws, permission, mutate)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, ws)
	}
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}
func fail(w http.ResponseWriter) { http.Error(w, "operation failed", 500) }
func (s *Service) Register(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}/web-analytics"
	m.HandleFunc("GET "+p+"/settings", s.route("analytics:read", false, s.getSettings))
	m.HandleFunc("PUT "+p+"/settings", s.route("analytics:write", true, s.putSettings))
	m.HandleFunc("GET "+p+"/report", s.route("analytics:read", false, s.report))
	m.HandleFunc("GET "+p+"/annotations", s.route("analytics:read", false, s.annotations))
	m.HandleFunc("POST "+p+"/annotations", s.route("analytics:write", true, s.addAnnotation))
	m.HandleFunc("DELETE "+p+"/annotations/{annotation}", s.route("analytics:write", true, s.deleteAnnotation))
	m.HandleFunc("POST "+p+"/events", s.route("analytics:write", true, s.record))
	m.HandleFunc("POST "+p+"/identify", s.route("analytics:write", true, s.identify))
	m.HandleFunc("OPTIONS /v1/public/web-analytics/{workspace}/events", s.collect)
	m.HandleFunc("POST /v1/public/web-analytics/{workspace}/events", s.collect)
	m.HandleFunc("GET /v1/public/web-analytics/{workspace}/script.js", func(w http.ResponseWriter, r *http.Request) {
		if !idPattern.MatchString(r.PathValue("workspace")) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(script))
	})
}
func (s *Service) getSettings(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	v, e := settings(r.Context(), db)
	if e != nil {
		fail(w)
		return
	}
	respond(w, v)
}
func (s *Service) putSettings(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var v Settings
	if !decode(w, r, &v) {
		return
	}
	if !validSettings(v) {
		http.Error(w, "invalid settings", 400)
		return
	}
	tx, e := db.Begin(r.Context())
	if e != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	if v.Origins == nil {
		v.Origins = []string{}
	}
	if v.ExcludedPaths == nil {
		v.ExcludedPaths = []string{}
	}
	_, e = tx.Exec(r.Context(), `UPDATE web_analytics_settings SET enabled=$1,identify_enabled=$2,origins=$3,excluded_paths=$4,attribution=$5,window_days=$6 WHERE singleton`, v.Enabled, v.IdentifyEnabled, v.Origins, v.ExcludedPaths, v.Attribution, v.WindowDays)
	if e == nil {
		_, e = tx.Exec(r.Context(), "DELETE FROM web_analytics_goals")
	}
	for _, g := range v.Goals {
		if e != nil {
			break
		}
		_, e = tx.Exec(r.Context(), "INSERT INTO web_analytics_goals(name,value,currency) VALUES($1,$2,$3)", g.Name, g.Value, g.Currency)
	}
	if e != nil || tx.Commit(r.Context()) != nil {
		fail(w)
		return
	}
	respond(w, v)
}

type identity struct {
	Contact string `json:"contact"`
	Expires int64  `json:"expires"`
}

func (s *Service) identify(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if s.Access.Authorize(r, r.PathValue("tenant"), ws, "contacts:read", false) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	var in struct {
		Contact string `json:"contact_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !idPattern.MatchString(in.Contact) {
		http.Error(w, "invalid contact", 400)
		return
	}
	var ok bool
	e := db.QueryRow(r.Context(), `SELECT identify_enabled AND enabled AND EXISTS(SELECT 1 FROM contacts WHERE id=$1::uuid) FROM web_analytics_settings WHERE singleton`, in.Contact).Scan(&ok)
	if e != nil || !ok || s.Vault == nil {
		http.Error(w, "identification unavailable", 403)
		return
	}
	expires := time.Now().Add(15 * time.Minute).Unix()
	b, _ := json.Marshal(identity{in.Contact, expires})
	token, e := s.Vault.Seal(b, "web-identity:"+ws)
	if e != nil {
		fail(w)
		return
	}
	respond(w, map[string]any{"token": base64.RawURLEncoding.EncodeToString(token), "expires_at": expires})
}
func (s *Service) parseIdentity(raw, ws string) string {
	if s.Vault == nil || len(raw) > 2048 {
		return ""
	}
	b, e := base64.RawURLEncoding.DecodeString(raw)
	if e != nil {
		return ""
	}
	b, e = s.Vault.Open(b, "web-identity:"+ws)
	if e != nil {
		return ""
	}
	var v identity
	if json.Unmarshal(b, &v) != nil || !idPattern.MatchString(v.Contact) || v.Expires <= time.Now().Unix() {
		return ""
	}
	return v.Contact
}

type Event struct {
	Session  string `json:"session"`
	EventID  string `json:"event_id"`
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Referrer string `json:"referrer"`
	Goal     string `json:"goal"`
	Consent  bool   `json:"consent"`
	Identity string `json:"identity_token"`
}

func parseEvent(in Event, origin string, cfg Settings) (path, ref, source, medium, campaign string, ok bool) {
	if !cfg.Enabled || !in.Consent || !idPattern.MatchString(in.Session) || !idPattern.MatchString(in.EventID) || (in.Kind != "pageview" && in.Kind != "conversion") || len(in.URL) > 2048 || len(in.Referrer) > 2048 {
		return
	}
	u, e := url.Parse(in.URL)
	if e != nil || u.User != nil || u.Scheme+"://"+u.Host != origin || !validOrigin(origin) {
		return
	}
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if len(path) > 512 {
		return
	}
	for _, prefix := range cfg.ExcludedPaths {
		if strings.HasPrefix(path, prefix) {
			return
		}
	}
	q := u.Query()
	source = q.Get("utm_source")
	medium = q.Get("utm_medium")
	campaign = q.Get("utm_campaign")
	if len(source) > 128 || len(medium) > 128 || len(campaign) > 128 {
		return
	}
	if v, e := url.Parse(in.Referrer); e == nil && (v.Scheme == "https" || v.Scheme == "http") && v.User == nil {
		ref = strings.ToLower(v.Hostname())
		if len(ref) > 255 {
			return
		}
	}
	if in.Kind == "conversion" {
		found := false
		for _, g := range cfg.Goals {
			if g.Name == in.Goal {
				found = true
			}
		}
		if !found {
			return
		}
	} else if in.Goal != "" {
		return
	}
	ok = true
	return
}
func (s *Service) collect(w http.ResponseWriter, r *http.Request) {
	ws, origin := r.PathValue("workspace"), r.Header.Get("Origin")
	if !idPattern.MatchString(ws) || !validOrigin(origin) || s.Access == nil {
		http.Error(w, "forbidden", 403)
		return
	}
	db, release, e := s.Access.AcquirePublicWorkspace(r.Context(), ws)
	if e != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	defer release()
	cfg, e := settings(r.Context(), db)
	if e != nil {
		fail(w)
		return
	}
	allowed := false
	for _, o := range cfg.Origins {
		if o == origin {
			allowed = true
		}
	}
	if !cfg.Enabled || !allowed {
		http.Error(w, "forbidden", 403)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "OPTIONS" {
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(204)
		return
	}
	if botPattern.MatchString(r.UserAgent()) {
		w.WriteHeader(204)
		return
	}
	var in Event
	if !decode(w, r, &in) {
		return
	}
	s.ingest(w, r, db, ws, origin, cfg, in)
}
func (s *Service) record(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var in Event
	if !decode(w, r, &in) {
		return
	}
	u, e := url.Parse(in.URL)
	if e != nil {
		http.Error(w, "invalid URL", 400)
		return
	}
	origin := u.Scheme + "://" + u.Host
	cfg, e := settings(r.Context(), db)
	if e != nil {
		fail(w)
		return
	}
	allowed := false
	for _, o := range cfg.Origins {
		if o == origin {
			allowed = true
		}
	}
	if !allowed || !cfg.Enabled {
		http.Error(w, "forbidden", 403)
		return
	}
	s.ingest(w, r, db, ws, origin, cfg, in)
}
func (s *Service) ingest(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws, origin string, cfg Settings, in Event) {
	path, ref, source, medium, campaign, ok := parseEvent(in, origin, cfg)
	if !ok {
		http.Error(w, "invalid event", 400)
		return
	}
	var contact any
	if in.Identity != "" {
		if !cfg.IdentifyEnabled {
			http.Error(w, "identification disabled", 403)
			return
		}
		id := s.parseIdentity(in.Identity, ws)
		if id == "" {
			http.Error(w, "invalid identity", 403)
			return
		}
		contact = id
	}
	hash := sha256.Sum256([]byte(ws + ":" + in.Session))
	var value float64
	var currency string
	if in.Kind == "conversion" {
		for _, g := range cfg.Goals {
			if g.Name == in.Goal {
				value = g.Value
				currency = g.Currency
				break
			}
		}
	}
	// Limit each session without persisting IP addresses or browser fingerprints.
	tx, e := db.Begin(r.Context())
	if e != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	_, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(7731001)")
	if e != nil {
		fail(w)
		return
	}
	var count, total int
	e = tx.QueryRow(r.Context(), `SELECT count(*) FILTER(WHERE session_hash=$1),count(*) FROM web_analytics_events WHERE occurred_at>now()-interval '1 minute'`, hash[:]).Scan(&count, &total)
	if e != nil {
		fail(w)
		return
	}
	if count >= 120 || total >= 6000 {
		http.Error(w, "rate limited", 429)
		return
	}
	_, e = tx.Exec(r.Context(), `INSERT INTO web_analytics_events(session_hash,contact_id,kind,path,referrer_host,source,medium,campaign,goal,value,currency,dedupe_key)
 SELECT $1,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12 WHERE $2::uuid IS NULL OR EXISTS(SELECT 1 FROM contacts WHERE id=$2::uuid)
 ON CONFLICT(dedupe_key) DO NOTHING`, hash[:], contact, in.Kind, path, ref, source, medium, campaign, in.Goal, value, currency, in.EventID)
	if e != nil || tx.Commit(r.Context()) != nil {
		fail(w)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) report(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	from, to := time.Now().UTC().AddDate(0, 0, -30), time.Now().UTC()
	var e error
	if x := r.URL.Query().Get("from"); x != "" {
		from, e = time.Parse(time.RFC3339, x)
		if e != nil {
			http.Error(w, "invalid from", 400)
			return
		}
	}
	if x := r.URL.Query().Get("to"); x != "" {
		to, e = time.Parse(time.RFC3339, x)
		if e != nil {
			http.Error(w, "invalid to", 400)
			return
		}
	}
	if !to.After(from) || to.Sub(from) > 366*24*time.Hour {
		http.Error(w, "invalid range", 400)
		return
	}
	group := r.URL.Query().Get("group")
	if group == "" {
		group = "campaign"
	}
	expressions := map[string]string{
		"campaign": "coalesce(nullif(t.campaign,''),'direct')",
		"source":   "coalesce(nullif(t.source,''),nullif(t.referrer_host,''),'direct')",
		"channel":  "coalesce(nullif(t.medium,''),CASE WHEN t.referrer_host<>'' THEN 'referral' ELSE 'direct' END)",
		"page":     "e.path", "goal": "coalesce(nullif(e.goal,''),'(none)')", "day": "to_char(e.occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD')",
	}
	expr, ok := expressions[group]
	if !ok {
		http.Error(w, "invalid group", 400)
		return
	}
	cfg, e := settings(r.Context(), db)
	if e != nil {
		fail(w)
		return
	}
	order := "DESC"
	if cfg.Attribution == "first_touch" {
		order = "ASC"
	}
	campaign := r.URL.Query().Get("campaign")
	if len(campaign) > 128 {
		http.Error(w, "invalid campaign", 400)
		return
	}
	// Attribution uses only pageviews in the same session and configured window.
	base := ` FROM web_analytics_events e LEFT JOIN LATERAL (
 SELECT p.source,p.medium,p.campaign,p.referrer_host FROM web_analytics_events p
 WHERE p.session_hash=e.session_hash AND p.kind='pageview' AND p.occurred_at<=e.occurred_at
 AND p.occurred_at>=e.occurred_at-($3::int * interval '1 day')
 ORDER BY p.occurred_at ` + order + `,p.id ` + order + ` LIMIT 1
 ) t ON true WHERE e.occurred_at >= $1 AND e.occurred_at < $2 AND ($4::text='' OR t.campaign=$4)`
	query := `SELECT ` + expr + `,count(*) FILTER(WHERE e.kind='pageview'),count(*) FILTER(WHERE e.kind='conversion'),
 coalesce(sum(e.value) FILTER(WHERE e.kind='conversion'),0)::float8,e.currency` + base + `
 GROUP BY 1,e.currency ORDER BY 1,e.currency LIMIT 1000`
	rows, e := db.Query(r.Context(), query, from, to, cfg.WindowDays, campaign)
	if e != nil {
		fail(w)
		return
	}
	defer rows.Close()
	type bucket struct {
		Key         string  `json:"key"`
		Pageviews   int64   `json:"pageviews"`
		Conversions int64   `json:"conversions"`
		Value       float64 `json:"value"`
		Currency    string  `json:"currency"`
	}
	items := []bucket{}
	for rows.Next() {
		var b bucket
		if rows.Scan(&b.Key, &b.Pageviews, &b.Conversions, &b.Value, &b.Currency) != nil {
			fail(w)
			return
		}
		items = append(items, b)
	}
	if rows.Err() != nil {
		fail(w)
		return
	}
	var sessions int64
	if db.QueryRow(r.Context(), "SELECT count(DISTINCT e.session_hash)"+base, from, to, cfg.WindowDays, campaign).Scan(&sessions) != nil {
		fail(w)
		return
	}
	respond(w, map[string]any{"items": items, "sessions": sessions, "attribution": cfg.Attribution, "window_days": cfg.WindowDays, "from": from, "to": to, "group": group})
}
func (s *Service) annotations(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	rows, e := db.Query(r.Context(), "SELECT id,at_date::text,label FROM web_analytics_annotations ORDER BY at_date DESC,id LIMIT 1000")
	if e != nil {
		fail(w)
		return
	}
	defer rows.Close()
	type annotation struct {
		ID    string `json:"id"`
		Date  string `json:"date"`
		Label string `json:"label"`
	}
	out := []annotation{}
	for rows.Next() {
		var a annotation
		if rows.Scan(&a.ID, &a.Date, &a.Label) != nil {
			fail(w)
			return
		}
		out = append(out, a)
	}
	if rows.Err() != nil {
		fail(w)
		return
	}
	respond(w, out)
}
func (s *Service) addAnnotation(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var a struct {
		Date  string `json:"date"`
		Label string `json:"label"`
	}
	if !decode(w, r, &a) {
		return
	}
	_, e := time.Parse("2006-01-02", a.Date)
	if e != nil || len(strings.TrimSpace(a.Label)) == 0 || len(a.Label) > 200 {
		http.Error(w, "invalid annotation", 400)
		return
	}
	var id string
	e = db.QueryRow(r.Context(), "INSERT INTO web_analytics_annotations(at_date,label) VALUES($1::date,$2) RETURNING id", a.Date, a.Label).Scan(&id)
	if e != nil {
		fail(w)
		return
	}
	respond(w, map[string]string{"id": id})
}
func (s *Service) deleteAnnotation(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	id := r.PathValue("annotation")
	if !idPattern.MatchString(id) {
		http.Error(w, "invalid id", 400)
		return
	}
	tag, e := db.Exec(r.Context(), "DELETE FROM web_analytics_annotations WHERE id=$1::uuid", id)
	if e != nil {
		fail(w)
		return
	}
	if tag.RowsAffected() == 0 {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(204)
}

// Consent is supplied by the host application's consent manager, never inferred.
const script = `(() => {
 const src = document.currentScript.src;
 const endpoint = src.replace(/script\.js(?:\?.*)?$/, 'events');
 const storageKey = 'flenooq-session:' + endpoint;
 window.flenoqTrack = async ({consent = false, goal = '', identity_token = ''} = {}) => {
   if (!consent || !globalThis.crypto?.randomUUID) return false;
   let session = crypto.randomUUID();
   try {
     const old = JSON.parse(sessionStorage.getItem(storageKey) || 'null');
     if (old && Date.now() - old.at < 1800000) session = old.id;
     sessionStorage.setItem(storageKey, JSON.stringify({id: session, at: Date.now()}));
   } catch (_) {}
   const page = new URL(location.href);
   const tags = new URLSearchParams();
   for (const key of ['utm_source','utm_medium','utm_campaign']) {
     if (page.searchParams.has(key)) tags.set(key, page.searchParams.get(key));
   }
   page.search = tags.toString(); page.hash = '';
   let referrer = '';
   try { referrer = document.referrer ? new URL(document.referrer).origin : ''; } catch (_) {}
   const response = await fetch(endpoint, {method: 'POST', credentials: 'omit', keepalive: true,
     headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
       session, event_id: crypto.randomUUID(), kind: goal ? 'conversion' : 'pageview',
       url: page.href, referrer, goal, consent: true, identity_token
     })});
   return response.ok;
 };
})();`
