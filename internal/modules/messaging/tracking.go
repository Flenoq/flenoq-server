package messaging

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/net/html"
)

var hostPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)

func safeDestination(raw string, hosts []string) bool {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if !hostPattern.MatchString(host) {
		return false
	}
	p := strings.ToLower(u.Path)
	for _, s := range []string{"unsubscribe", "unsub", "preference", "password", "reset", "confirm", "token", "login", "auth", "optout", "opt-out"} {
		if strings.Contains(p, s) {
			return false
		}
	}
	for _, h := range hosts {
		if host == h {
			return true
		}
	}
	return false
}
func trackingToken(v *secrets.Vault, ws string) (string, []byte, error) {
	raw := make([]byte, 24)
	if _, e := rand.Read(raw); e != nil {
		return "", nil, e
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	mac := v.Fingerprints("tracking-token:"+ws, id)[0]
	hash := sha256.Sum256([]byte(id))
	return id + "." + base64.RawURLEncoding.EncodeToString(mac), hash[:], nil
}
func verifyTrackingToken(v *secrets.Vault, ws, token string) ([]byte, bool) {
	p := strings.Split(token, ".")
	if len(p) != 2 || len(p[0]) != 32 {
		return nil, false
	}
	mac, e := base64.RawURLEncoding.DecodeString(p[1])
	if e != nil || len(mac) != 32 {
		return nil, false
	}
	valid := 0
	for _, candidate := range v.Fingerprints("tracking-token:"+ws, p[0]) {
		valid |= subtle.ConstantTimeCompare(mac, candidate)
	}
	if valid != 1 {
		return nil, false
	}
	h := sha256.Sum256([]byte(p[0]))
	return h[:], true
}

// prepareTracking creates opaque, workspace-bound capabilities only after explicit
// workspace and contact consent. HTML outside eligible anchors is preserved.
func (s *Service) prepareTracking(ctx context.Context, tx pgx.Tx, ws, id, to, body string, requested bool) (string, error) {
	if !requested || !validPublicOrigin(s.Origin) {
		return body, nil
	}
	email, e := contacts.NormalizeEmail(to)
	if e != nil {
		return body, nil
	}
	var opens, clicks bool
	var hosts []string
	var contact string
	e = tx.QueryRow(ctx, `SELECT d.track_opens,d.track_clicks,d.allowed_hosts,c.id
 FROM delivery_settings d JOIN contacts c ON c.email=$1 JOIN contact_tracking_consent p ON p.contact_id=c.id AND p.allowed
 WHERE d.singleton`, email).Scan(&opens, &clicks, &hosts, &contact)
	if errors.Is(e, pgx.ErrNoRows) {
		return body, nil
	}
	if e != nil {
		return "", e
	}
	origin := s.Origin
	var domain string
	if e = tx.QueryRow(ctx, "SELECT domain FROM delivery_domain WHERE singleton AND verified_at>now()-interval '30 days'").Scan(&domain); e == nil && validDomain(domain) {
		origin = "https://" + domain
	} else if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return "", e
	}
	issue := func(kind string, dest any) (string, error) {
		token, hash, e := trackingToken(s.Vault, ws)
		if e != nil {
			return "", e
		}
		_, e = tx.Exec(ctx, `INSERT INTO tracking_tokens(token_hash,message_id,contact_id,kind,destination,expires_at)
  VALUES($1,$2,$3,$4,$5,now()+interval '30 days')`, hash, id, contact, kind, dest)
		return origin + "/track/" + ws + "/" + token, e
	}
	links := 0
	var out bytes.Buffer
	z := html.NewTokenizer(strings.NewReader(body))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() != io.EOF {
				return "", z.Err()
			}
			break
		}
		raw := append([]byte(nil), z.Raw()...)
		if clicks && (tt == html.StartTagToken || tt == html.SelfClosingTagToken) {
			tok := z.Token()
			if tok.Data == "a" {
				opted := false
				for _, a := range tok.Attr {
					if a.Key == "data-flenoq-track" && a.Val == "true" {
						opted = true
					}
				}
				changed := false
				for i, a := range tok.Attr {
					if opted && a.Key == "href" && links < 100 && safeDestination(a.Val, hosts) {
						links++
						link, e := issue("click", a.Val)
						if e != nil {
							return "", e
						}
						tok.Attr[i].Val = link
						changed = true
					}
				}
				if changed {
					raw = []byte(tok.String())
				}
			}
		}
		out.Write(raw)
	}
	if opens {
		link, e := issue("open", nil)
		if e != nil {
			return "", e
		}
		out.WriteString(`<img src="` + link + `" width="1" height="1" alt="" style="display:none">`)
	}
	return out.String(), nil
}

var pixel = []byte{71, 73, 70, 56, 57, 97, 1, 0, 1, 0, 128, 0, 0, 0, 0, 0, 255, 255, 255, 33, 249, 4, 1, 0, 0, 0, 0, 44, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 68, 1, 0, 59}

func (s *Service) track(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Referrer-Policy", "no-referrer")
	ws := r.PathValue("workspace")
	if !validProviderID(ws) {
		http.NotFound(w, r)
		return
	}
	hash, ok := verifyTrackingToken(s.Vault, ws, r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	var tenant string
	if s.Access.System.QueryRow(r.Context(), "SELECT tenant_id FROM workspaces WHERE id=$1 AND state='active'", ws).Scan(&tenant) != nil {
		http.NotFound(w, r)
		return
	}
	db, release, e := s.Access.AcquireVerified(r.Context(), tenant, ws)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	defer release()
	tx, e := db.Begin(r.Context())
	if e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock_shared(81492035)"); e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	var kind string
	var dest *string
	var allowed, opens, clicks bool
	e = tx.QueryRow(r.Context(), `SELECT t.kind,t.destination,coalesce(p.allowed,false),d.track_opens,d.track_clicks
 FROM tracking_tokens t JOIN delivery_settings d ON d.singleton
 LEFT JOIN contact_tracking_consent p ON p.contact_id=t.contact_id
 WHERE t.token_hash=$1 AND t.expires_at>now()`, hash).Scan(&kind, &dest, &allowed, &opens, &clicks)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	if kind == "click" && (dest == nil || !safeDestination(*dest, []string{destinationHost(*dest)})) {
		http.NotFound(w, r)
		return
	}
	if (kind == "open" && allowed && opens) || (kind == "click" && allowed && clicks) {
		_, e = tx.Exec(r.Context(), "INSERT INTO tracking_observations(token_hash) VALUES($1) ON CONFLICT DO NOTHING", hash)
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
	}
	if e = tx.Commit(r.Context()); e != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	if kind == "click" {
		http.Redirect(w, r, *dest, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "image/gif")
	_, _ = w.Write(pixel)
}
func destinationHost(s string) string {
	u, e := url.Parse(s)
	if e != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func (s *Service) trackingSettings(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	b, e := ReadTrackingSettings(r.Context(), db)
	if e != nil {
		failed(w)
		return
	}
	response(w, 200, b)
}
func validPublicOrigin(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}
