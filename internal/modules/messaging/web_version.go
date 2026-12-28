package messaging

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	htmlnode "golang.org/x/net/html"
)

type WebVersionSettings struct {
	Enabled bool `json:"enabled"`
}

func (s *Service) registerWebVersions(m *http.ServeMux, p string) {
	m.HandleFunc("GET "+p+"/delivery/web-version", s.route("tracking:read", false, s.getWebVersion))
	m.HandleFunc("PUT "+p+"/delivery/web-version", s.route("tracking:manage", true, s.putWebVersion))
	m.HandleFunc("GET /web/{workspace}/{token}", s.webVersion)
}
func (s *Service) getWebVersion(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var v WebVersionSettings
	if err := db.QueryRow(r.Context(), "SELECT enabled FROM web_version_settings WHERE singleton").Scan(&v.Enabled); err != nil {
		failed(w)
		return
	}
	response(w, 200, v)
}
func (s *Service) putWebVersion(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Enabled == nil {
		http.Error(w, "invalid request", 400)
		return
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(81492033)"); err != nil {
		failed(w)
		return
	}
	if _, err = tx.Exec(r.Context(), "UPDATE web_version_settings SET enabled=$1 WHERE singleton", *in.Enabled); err != nil {
		failed(w)
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		failed(w)
		return
	}
	response(w, 200, WebVersionSettings{Enabled: *in.Enabled})
}
func (s *Service) newWebToken(ws string) (string, []byte, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	mac := s.Vault.Fingerprints("web-version:"+ws, id)[0]
	hash := sha256.Sum256([]byte(id))
	return id + "." + base64.RawURLEncoding.EncodeToString(mac), hash[:], nil
}
func (s *Service) webTokenHash(ws, token string) ([]byte, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || len(parts[0]) != 32 {
		return nil, false
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(mac) != 32 {
		return nil, false
	}
	valid := 0
	for _, candidate := range s.Vault.Fingerprints("web-version:"+ws, parts[0]) {
		valid |= subtle.ConstantTimeCompare(mac, candidate)
	}
	if valid != 1 {
		return nil, false
	}
	hash := sha256.Sum256([]byte(parts[0]))
	return hash[:], true
}

// prepareWebVersion never stores the bearer token; only its hash is persisted.
// The page serves the original message, before tracking pixels are injected.
func (s *Service) prepareWebVersion(ctx context.Context, tx pgx.Tx, ws, id, body string) (string, bool, error) {
	var enabled bool
	if err := tx.QueryRow(ctx, "SELECT enabled FROM web_version_settings WHERE singleton").Scan(&enabled); err != nil {
		return "", false, err
	}
	if !enabled || !validPublicOrigin(s.Origin) {
		return "", false, nil
	}
	origin := s.Origin
	var domain string
	err := tx.QueryRow(ctx, "SELECT domain FROM delivery_domain WHERE singleton AND verified_at>now()-interval '30 days'").Scan(&domain)
	if err == nil && validDomain(domain) {
		origin = "https://" + domain
	} else if err != nil && err != pgx.ErrNoRows {
		return "", false, err
	}
	token, hash, err := s.newWebToken(ws)
	if err != nil {
		return "", false, err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO web_versions(token_hash,message_id,expires_at) VALUES($1,$2,now()+interval '30 days')", hash, id); err != nil {
		return "", false, err
	}
	link := origin + "/web/" + ws + "/" + token
	snippet := `<p><a href="` + html.EscapeString(link) + `" rel="noreferrer">View in browser</a></p>`
	if pos := strings.LastIndex(strings.ToLower(body), "</body>"); pos >= 0 {
		body = body[:pos] + snippet + body[pos:]
	} else {
		body += snippet
	}
	return body, true, nil
}

var cssValue = regexp.MustCompile(`^[a-zA-Z0-9 #%,.()/-]{1,120}$`)
var safeStyle = map[string]bool{"color": true, "background-color": true, "font-family": true, "font-size": true, "font-weight": true, "font-style": true, "line-height": true, "text-align": true, "text-decoration": true, "padding": true, "padding-left": true, "padding-right": true, "padding-top": true, "padding-bottom": true, "margin": true, "border": true, "border-radius": true, "width": true, "max-width": true, "height": true, "vertical-align": true}

func cleanStyle(raw string) string {
	var out []string
	for _, part := range strings.Split(raw, ";") {
		key, val, ok := strings.Cut(part, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		lower := strings.ToLower(val)
		if ok && safeStyle[key] && cssValue.MatchString(val) && !strings.Contains(lower, "url") && !strings.Contains(lower, "expression") && !strings.Contains(lower, "var(") {
			out = append(out, key+":"+val)
		}
	}
	return strings.Join(out, ";")
}

var allowedTags = map[string]bool{"p": true, "div": true, "span": true, "br": true, "hr": true, "strong": true, "b": true, "em": true, "i": true, "u": true, "h1": true, "h2": true, "h3": true, "h4": true, "ul": true, "ol": true, "li": true, "table": true, "thead": true, "tbody": true, "tr": true, "td": true, "th": true, "a": true, "img": true, "blockquote": true}
var dropTags = map[string]bool{"script": true, "style": true, "iframe": true, "object": true, "embed": true, "svg": true, "math": true, "template": true, "form": true, "noscript": true}

func safeImageData(v string) bool {
	for _, prefix := range []string{"data:image/png;base64,", "data:image/jpeg;base64,", "data:image/gif;base64,"} {
		if strings.HasPrefix(v, prefix) && len(v) <= 350000 {
			_, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, prefix))
			return err == nil
		}
	}
	return false
}
func sanitizeWebBody(raw string) string {
	doc, err := htmlnode.Parse(strings.NewReader(raw))
	if err != nil {
		return ""
	}
	var out bytes.Buffer
	var walk func(*htmlnode.Node)
	walk = func(n *htmlnode.Node) {
		if n.Type == htmlnode.TextNode {
			out.WriteString(html.EscapeString(n.Data))
			return
		}
		if n.Type != htmlnode.ElementNode {
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
			return
		}
		tag := strings.ToLower(n.Data)
		if n.Namespace != "" || dropTags[tag] {
			return
		}
		if tag == "head" {
			return
		}
		if !allowedTags[tag] {
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
			return
		}
		out.WriteByte('<')
		out.WriteString(tag)
		for _, a := range n.Attr {
			k := strings.ToLower(a.Key)
			v := a.Val
			keep := false
			if a.Namespace != "" {
				continue
			}
			switch k {
			case "style":
				v = cleanStyle(v)
				keep = v != ""
			case "alt", "title", "align", "width", "height", "colspan", "rowspan":
				keep = len(v) <= 256
			case "href":
				if tag == "a" {
					u, e := url.Parse(v)
					keep = e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
				}
			case "src":
				keep = tag == "img" && safeImageData(v)
			}
			if keep {
				out.WriteByte(' ')
				out.WriteString(k)
				out.WriteString(`="`)
				out.WriteString(html.EscapeString(v))
				out.WriteByte('"')
			}
		}
		out.WriteByte('>')
		if tag == "br" || tag == "hr" || tag == "img" {
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		out.WriteString("</" + tag + ">")
	}
	walk(doc)
	return out.String()
}
func (s *Service) webVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox")
	ws := r.PathValue("workspace")
	if !validProviderID(ws) {
		http.NotFound(w, r)
		return
	}
	hash, ok := s.webTokenHash(ws, r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	var tenant string
	if s.Access.System.QueryRow(r.Context(), "SELECT tenant_id FROM workspaces WHERE id=$1 AND state='active'", ws).Scan(&tenant) != nil {
		http.NotFound(w, r)
		return
	}
	db, release, err := s.Access.AcquireVerified(r.Context(), tenant, ws)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer release()
	var body string
	err = db.QueryRow(r.Context(), `SELECT m.html FROM web_versions v JOIN messages m ON m.id=v.message_id
 JOIN web_version_settings s ON s.singleton AND s.enabled
 WHERE v.token_hash=$1 AND v.expires_at>now() AND m.web_version_requested
 AND m.content_redacted_at IS NULL AND m.status IN ('processing','accepted','unknown')`, hash).Scan(&body)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<!doctype html><meta charset=utf-8><title>Message</title>"+sanitizeWebBody(body))
}
