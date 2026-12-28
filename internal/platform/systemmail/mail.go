// Package systemmail delivers installation-level identity mail independently
// of workspace providers. Payloads are encrypted at rest; uncertain SMTP
// outcomes are never retried automatically.
package systemmail

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	DB                                *pgxpool.Pool
	Vault                             *secrets.Vault
	Origin                            string
	host                              string
	port                              int
	tlsMode, from, username, password string
	templates                         map[string]Template
}
type payload struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// NewFromEnv returns nil when the feature is not configured.
func NewFromEnv(db *pgxpool.Pool, vault *secrets.Vault, origin string) (*Service, error) {
	host := os.Getenv("FLENOQ_SYSTEM_SMTP_HOST")
	if host == "" {
		return nil, nil
	}
	port, e := strconv.Atoi(os.Getenv("FLENOQ_SYSTEM_SMTP_PORT"))
	mode := os.Getenv("FLENOQ_SYSTEM_SMTP_TLS")
	from := os.Getenv("FLENOQ_SYSTEM_SMTP_FROM")
	u, e2 := url.Parse(origin)
	_, e3 := mail.ParseAddress(from)
	username, password := os.Getenv("FLENOQ_SYSTEM_SMTP_USERNAME"), os.Getenv("FLENOQ_SYSTEM_SMTP_PASSWORD")
	if e != nil || port < 1 || port > 65535 || (mode != "starttls" && mode != "implicit") || e2 != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || e3 != nil ||
		strings.ContainsAny(host+from+username+password, "\r\n") || strings.ContainsAny(host, " /\\") || (username == "" && password != "") || db == nil || vault == nil {
		return nil, errors.New("invalid system SMTP configuration")
	}
	templates, err := loadTemplates(os.Getenv("FLENOQ_SYSTEM_MAIL_TEMPLATES_FILE"))
	if err != nil {
		return nil, err
	}
	return &Service{DB: db, Vault: vault, Origin: strings.TrimRight(origin, "/"), host: host, port: port, tlsMode: mode, from: from, username: username, password: password, templates: templates}, nil
}

// Enqueue must be called in the same transaction as the token creation.
func (s *Service) Enqueue(ctx context.Context, tx pgx.Tx, to, subject, body string) error {
	a, e := mail.ParseAddress(to)
	if e != nil || a.Address != to || len(to) > 254 || len(subject) > 200 || len(body) > 8192 || strings.ContainsAny(to+subject, "\r\n") {
		return errors.New("invalid system mail")
	}
	var id string
	if e = tx.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&id); e != nil {
		return e
	}
	raw, e := json.Marshal(payload{to, subject, body})
	if e != nil {
		return e
	}
	sealed, e := s.Vault.Seal(raw, "system-mail:"+id)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "INSERT INTO system_mail_jobs(id,payload_sealed) VALUES($1,$2)", id, sealed)
	return e
}

// ProcessOne atomically claims one job. A lost lease becomes unknown rather
// than retrying a message that may already have reached the SMTP server.
func (s *Service) ProcessOne(ctx context.Context) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "UPDATE system_mail_jobs SET state='unknown',lease_until=NULL WHERE state='sending' AND lease_until<now()"); e != nil {
		return e
	}
	var id string
	var blob []byte
	var attempts int
	e = tx.QueryRow(ctx, `SELECT id,payload_sealed,attempts FROM system_mail_jobs WHERE state='pending' AND available_at<=now()
 ORDER BY available_at,id FOR UPDATE SKIP LOCKED LIMIT 1`).Scan(&id, &blob, &attempts)
	if e == pgx.ErrNoRows {
		return tx.Commit(ctx)
	}
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE system_mail_jobs SET state='sending',attempts=attempts+1,lease_until=now()+interval '2 minutes' WHERE id=$1", id); e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	state := "failed"
	raw, e := s.Vault.Open(blob, "system-mail:"+id)
	var p payload
	if e == nil && json.Unmarshal(raw, &p) == nil {
		var uncertain bool
		e, uncertain = s.send(ctx, id, p)
		if e == nil {
			state = "accepted"
		} else if uncertain {
			state = "unknown"
		} else if attempts < 3 {
			state = "pending"
		}
	}
	_, e = s.DB.Exec(ctx, `UPDATE system_mail_jobs SET state=$2,lease_until=NULL,
  available_at=now()+interval '1 minute',payload_sealed=CASE WHEN $2='pending' THEN payload_sealed ELSE ''::bytea END
  WHERE id=$1 AND state='sending'`, id, state)
	return e
}

func (s *Service) send(ctx context.Context, id string, p payload) (error, bool) {
	return s.sendTLS(ctx, id, p, &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12})
}

func (s *Service) sendTLS(ctx context.Context, id string, p payload, tc *tls.Config) (error, bool) {
	from, e := mail.ParseAddress(s.from)
	if e != nil {
		return e, false
	}
	to, e := mail.ParseAddress(p.To)
	if e != nil || to.Address != p.To || strings.ContainsAny(p.To+p.Subject, "\r\n") {
		return errors.New("invalid recipient"), false
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, e := d.DialContext(ctx, "tcp", net.JoinHostPort(s.host, strconv.Itoa(s.port)))
	if e != nil {
		return e, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
	if s.tlsMode == "implicit" {
		c := tls.Client(conn, tc)
		if e = c.HandshakeContext(ctx); e != nil {
			return e, false
		}
		conn = c
	}
	client, e := smtp.NewClient(conn, s.host)
	if e != nil {
		return e, false
	}
	defer client.Close()
	if e = client.Hello(systemMailHello(s.Origin)); e != nil {
		return e, false
	}
	if s.tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("TLS required"), false
		}
		if e = client.StartTLS(tc); e != nil {
			return e, false
		}
	}
	if s.username != "" {
		if e = client.Auth(smtp.PlainAuth("", s.username, s.password, s.host)); e != nil {
			return e, false
		}
	}
	if e = client.Mail(from.Address); e != nil {
		return e, false
	}
	if e = client.Rcpt(to.Address); e != nil {
		return e, false
	}
	writer, e := client.Data()
	if e != nil {
		return e, false
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: <%s@flenoq.invalid>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n", from.String(), to.String(), mime.QEncoding.Encode("utf-8", p.Subject), id, p.Body)
	if _, e = writer.Write([]byte(msg)); e != nil {
		return e, true
	}
	if e = writer.Close(); e != nil {
		return e, true
	}
	_ = client.Quit()
	return nil, false
}

func systemMailHello(origin string) string {
	host := strings.TrimSpace(origin)
	if parsed, err := url.Parse(origin); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	}
	if host == "" || !strings.Contains(host, ".") || strings.ContainsAny(host, " \r\n/") {
		return "flenoq.local"
	}
	return host
}

func (s *Service) Run(ctx context.Context) {
	if s == nil {
		return
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		_ = s.ProcessOne(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
