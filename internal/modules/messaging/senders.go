package messaging

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrSenderInvalid = errors.New("invalid sender")
var ErrSenderConflict = errors.New("sender conflict")
var senderSelector = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
var brandColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

type Sender struct {
	ID        string     `json:"id"`
	Email     string     `json:"email"`
	Domain    string     `json:"domain"`
	Selector  string     `json:"selector"`
	Challenge string     `json:"challenge"`
	Ownership bool       `json:"ownership_ok"`
	SPF       bool       `json:"spf_ok"`
	DKIM      bool       `json:"dkim_ok"`
	DMARC     bool       `json:"dmarc_ok"`
	CheckedAt *time.Time `json:"checked_at"`
}
type SenderInput struct {
	Email    string `json:"email"`
	Selector string `json:"selector"`
}

func normalizeSender(raw string) (email, domain string, ok bool) {
	a, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil || strings.ContainsAny(raw, "\r\n") {
		return "", "", false
	}
	email = strings.ToLower(a.Address)
	at := strings.LastIndexByte(email, '@')
	if at < 1 || len(email) > 254 {
		return "", "", false
	}
	domain = email[at+1:]
	return email, domain, validDomain(domain)
}
func scanSender(row interface{ Scan(...any) error }) (Sender, error) {
	var s Sender
	err := row.Scan(&s.ID, &s.Email, &s.Domain, &s.Selector, &s.Challenge, &s.Ownership, &s.SPF, &s.DKIM, &s.DMARC, &s.CheckedAt)
	return s, err
}

const senderColumns = "id,email,domain,selector,challenge,ownership_ok,spf_ok,dkim_ok,dmarc_ok,checked_at"

func ListSenders(ctx context.Context, db *pgxpool.Pool) ([]Sender, error) {
	rows, err := db.Query(ctx, "SELECT "+senderColumns+" FROM senders ORDER BY email")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Sender{}
	for rows.Next() {
		s, e := scanSender(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
func CreateSender(ctx context.Context, db *pgxpool.Pool, in SenderInput) (Sender, error) {
	email, domain, ok := normalizeSender(in.Email)
	if !ok || !senderSelector.MatchString(in.Selector) {
		return Sender{}, ErrSenderInvalid
	}
	var random [24]byte
	if _, err := rand.Read(random[:]); err != nil {
		return Sender{}, err
	}
	challenge := "flenoq=" + hex.EncodeToString(random[:])
	s, err := scanSender(db.QueryRow(ctx, `INSERT INTO senders(email,domain,selector,challenge) VALUES($1,$2,$3,$4)
 ON CONFLICT(email) DO NOTHING RETURNING `+senderColumns, email, domain, in.Selector, challenge))
	if errors.Is(err, pgx.ErrNoRows) {
		return Sender{}, ErrSenderConflict
	}
	return s, err
}

// dnsEvidence checks published records, not effective SPF evaluation or
// DMARC alignment. A provider must actually sign with the selected DKIM key.
type dnsEvidence struct{ ownership, spf, dkim, dmarc bool }
type txtLookup func(context.Context, string) ([]string, error)

func tags(record string) map[string]string {
	result := map[string]string{}
	for _, piece := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(piece), "=")
		if ok {
			key := strings.ToLower(strings.TrimSpace(k))
			if _, dup := result[key]; dup {
				return nil
			}
			result[key] = strings.TrimSpace(v)
		}
	}
	return result
}
func hasSPF(records []string) bool {
	n := 0
	for _, r := range records {
		fields := strings.Fields(strings.ToLower(r))
		if len(fields) > 0 && fields[0] == "v=spf1" {
			n++
		}
	}
	return n == 1
}
func hasDKIM(records []string) bool {
	n := 0
	for _, r := range records {
		t := tags(r)
		if t == nil {
			continue
		}
		if v := t["v"]; v != "" && !strings.EqualFold(v, "DKIM1") {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(t["p"]), ""))
		if err != nil {
			continue
		}
		kind := strings.ToLower(t["k"])
		valid := false
		if kind == "ed25519" {
			valid = len(key) == 32
		} else if kind == "" || kind == "rsa" {
			if parsed, err := x509.ParsePKIXPublicKey(key); err == nil {
				if pub, ok := parsed.(*rsa.PublicKey); ok {
					valid = pub.N.BitLen() >= 1024
				}
			} else if pub, err := x509.ParsePKCS1PublicKey(key); err == nil {
				valid = pub.N.BitLen() >= 1024
			}
		}
		if valid {
			n++
		}
	}
	return n == 1
}
func hasDMARC(records []string) bool {
	n := 0
	for _, r := range records {
		t := tags(r)
		if t == nil || !strings.EqualFold(t["v"], "DMARC1") {
			continue
		}
		switch strings.ToLower(t["p"]) {
		case "none", "quarantine", "reject":
			n++
		}
	}
	return n == 1
}
func inspectSenderDNS(ctx context.Context, s Sender, lookup txtLookup) dnsEvidence {
	match := func(name string) []string {
		r, err := lookup(ctx, name)
		if err != nil {
			return nil
		}
		return r
	}
	var d dnsEvidence
	for _, r := range match("_flenoq-sender." + s.Domain) {
		if subtle.ConstantTimeCompare([]byte(r), []byte(s.Challenge)) == 1 {
			d.ownership = true
		}
	}
	d.spf = hasSPF(match(s.Domain))
	d.dkim = hasDKIM(match(s.Selector + "._domainkey." + s.Domain))
	d.dmarc = hasDMARC(match("_dmarc." + s.Domain))
	return d
}
func VerifySender(ctx context.Context, db *pgxpool.Pool, id string) (Sender, error) {
	if !validProviderID(id) {
		return Sender{}, ErrSenderInvalid
	}
	s, err := scanSender(db.QueryRow(ctx, "SELECT "+senderColumns+" FROM senders WHERE id=$1", id))
	if err != nil {
		return s, err
	}
	limited, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	evidence := inspectSenderDNS(limited, s, net.DefaultResolver.LookupTXT)
	tx, err := db.Begin(ctx)
	if err != nil {
		return s, err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492033)"); err != nil {
		return s, err
	}
	s, err = scanSender(tx.QueryRow(ctx, `UPDATE senders SET ownership_ok=$2,spf_ok=$3,dkim_ok=$4,dmarc_ok=$5,checked_at=now()
 WHERE id=$1 RETURNING `+senderColumns, id, evidence.ownership, evidence.spf, evidence.dkim, evidence.dmarc))
	if err != nil {
		return s, err
	}
	return s, tx.Commit(ctx)
}
func DeleteSender(ctx context.Context, db *pgxpool.Pool, id string) error {
	if !validProviderID(id) {
		return ErrSenderInvalid
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492033)"); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "DELETE FROM senders WHERE id=$1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrSenderInvalid
	}
	return tx.Commit(ctx)
}

type SenderPolicy struct {
	RequireVerified bool `json:"require_verified"`
}

func ReadSenderPolicy(ctx context.Context, db *pgxpool.Pool) (SenderPolicy, error) {
	var p SenderPolicy
	err := db.QueryRow(ctx, "SELECT require_verified FROM sender_policy WHERE singleton").Scan(&p.RequireVerified)
	return p, err
}
func SaveSenderPolicy(ctx context.Context, db *pgxpool.Pool, p SenderPolicy) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492033)"); err != nil {
		return err
	}
	if p.RequireVerified {
		var ok bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM senders WHERE ownership_ok AND spf_ok AND dkim_ok AND dmarc_ok AND checked_at>now()-interval '30 days')").Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrSenderConflict
		}
	}
	if _, err = tx.Exec(ctx, "UPDATE sender_policy SET require_verified=$1 WHERE singleton", p.RequireVerified); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// senderAllowed is called while the worker holds the test-mode shared lock.
// Policy changes and sender revocation take its exclusive counterpart.
func senderAllowed(ctx context.Context, tx pgx.Tx, from string) (bool, error) {
	email, _, ok := normalizeSender(from)
	if !ok {
		return false, nil
	}
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT NOT require_verified OR EXISTS(SELECT 1 FROM senders
 WHERE email=$1 AND ownership_ok AND spf_ok AND dkim_ok AND dmarc_ok AND checked_at>now()-interval '30 days')
 FROM sender_policy WHERE singleton`, email).Scan(&allowed)
	return allowed, err
}

type WorkspaceBrand struct {
	Name         string `json:"name"`
	LogoURL      string `json:"logo_url"`
	PrimaryColor string `json:"primary_color"`
}

func ReadBrand(ctx context.Context, db *pgxpool.Pool) (WorkspaceBrand, error) {
	var b WorkspaceBrand
	err := db.QueryRow(ctx, "SELECT name,logo_url,primary_color FROM workspace_brand WHERE singleton").Scan(&b.Name, &b.LogoURL, &b.PrimaryColor)
	return b, err
}
func SaveBrand(ctx context.Context, db *pgxpool.Pool, b WorkspaceBrand) error {
	b.Name = strings.TrimSpace(b.Name)
	if len(b.Name) > 120 || strings.ContainsAny(b.Name, "\r\n") || len(b.LogoURL) > 2048 || b.PrimaryColor != "" && !brandColor.MatchString(b.PrimaryColor) {
		return ErrSenderInvalid
	}
	if b.LogoURL != "" {
		u, err := url.Parse(b.LogoURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return ErrSenderInvalid
		}
	}
	_, err := db.Exec(ctx, "UPDATE workspace_brand SET name=$1,logo_url=$2,primary_color=$3 WHERE singleton", b.Name, b.LogoURL, b.PrimaryColor)
	return err
}

func senderError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrSenderInvalid):
		http.Error(w, "invalid sender configuration", 400)
	case errors.Is(err, ErrSenderConflict):
		http.Error(w, "sender configuration conflict", 409)
	case errors.Is(err, pgx.ErrNoRows):
		http.Error(w, "not found", 404)
	default:
		failed(w)
	}
}
func (s *Service) registerSenders(m *http.ServeMux, p string) {
	m.HandleFunc("GET "+p+"/senders", s.route("providers:read", false, s.listSenders))
	m.HandleFunc("POST "+p+"/senders", s.route("providers:manage", true, s.createSender))
	m.HandleFunc("POST "+p+"/senders/{sender}/verify", s.route("providers:manage", true, s.verifySender))
	m.HandleFunc("DELETE "+p+"/senders/{sender}", s.route("providers:manage", true, s.deleteSender))
	m.HandleFunc("GET "+p+"/sender-policy", s.route("providers:read", false, s.getSenderPolicy))
	m.HandleFunc("PUT "+p+"/sender-policy", s.route("providers:manage", true, s.putSenderPolicy))
	m.HandleFunc("GET "+p+"/brand", s.route("providers:read", false, s.getBrand))
	m.HandleFunc("PUT "+p+"/brand", s.route("providers:manage", true, s.putBrand))
}
func (s *Service) listSenders(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := ListSenders(r.Context(), db)
	if err != nil {
		senderError(w, err)
		return
	}
	response(w, 200, map[string]any{"items": out})
}
func (s *Service) createSender(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in SenderInput
	if !decode(w, r, &in) {
		return
	}
	out, err := CreateSender(r.Context(), db, in)
	if err != nil {
		senderError(w, err)
		return
	}
	response(w, 201, out)
}
func (s *Service) verifySender(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := VerifySender(r.Context(), db, r.PathValue("sender"))
	if err != nil {
		senderError(w, err)
		return
	}
	response(w, 200, out)
}
func (s *Service) deleteSender(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if err := DeleteSender(r.Context(), db, r.PathValue("sender")); err != nil {
		senderError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) getSenderPolicy(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := ReadSenderPolicy(r.Context(), db)
	if err != nil {
		senderError(w, err)
		return
	}
	response(w, 200, out)
}
func (s *Service) putSenderPolicy(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in struct {
		RequireVerified *bool `json:"require_verified"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.RequireVerified == nil {
		senderError(w, ErrSenderInvalid)
		return
	}
	p := SenderPolicy{RequireVerified: *in.RequireVerified}
	if err := SaveSenderPolicy(r.Context(), db, p); err != nil {
		senderError(w, err)
		return
	}
	response(w, 200, p)
}
func (s *Service) getBrand(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	b, err := ReadBrand(r.Context(), db)
	if err != nil {
		senderError(w, err)
		return
	}
	response(w, 200, b)
}
func (s *Service) putBrand(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b WorkspaceBrand
	if !decode(w, r, &b) {
		return
	}
	if err := SaveBrand(r.Context(), db, b); err != nil {
		senderError(w, err)
		return
	}
	response(w, 200, b)
}
