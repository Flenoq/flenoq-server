// Package smtpbridge accepts authenticated legacy SMTP submissions over TLS.
// It does not relay directly: delivery is handed to the platform's message queue.
package smtpbridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

const MaxMessageBytes = 2 << 20

var scopePattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type Message struct {
	IdempotencyKey    string
	To, Subject, HTML string
	Envelope          messaging.Envelope
}

// Authorize must validate a non-revoked workspace API key with messages:send.
// Deliver must revalidate that key before enqueueing, preserving test mode.
type Authorize func(context.Context, string, string, string) bool
type Deliver func(context.Context, string, string, string, Message) error

type backend struct {
	authorize Authorize
	deliver   Deliver
	mu        sync.Mutex
	attempts  map[string]window
	sends     map[string]window
}
type window struct {
	start time.Time
	count int
}

func allow(m map[string]window, key string, limit int, now time.Time) bool {
	w, ok := m[key]
	if !ok || now.Sub(w.start) >= time.Minute {
		if len(m) >= 4096 && !ok {
			for k, v := range m {
				if now.Sub(v.start) >= time.Minute {
					delete(m, k)
				}
			}
			if len(m) >= 4096 {
				return false
			}
		}
		w = window{start: now}
	}
	if w.count >= limit {
		return false
	}
	w.count++
	m[key] = w
	return true
}

// New creates a STARTTLS server. A certificate must be supplied; insecure
// authentication is never enabled. Serve via a listener or ListenAndServe.
func New(config *tls.Config, authorize Authorize, deliver Deliver) (*smtp.Server, error) {
	if config == nil || (len(config.Certificates) == 0 && config.GetCertificate == nil && config.GetConfigForClient == nil) || authorize == nil || deliver == nil {
		return nil, errors.New("TLS certificate and callbacks required")
	}
	cfg := config.Clone()
	cfg.MinVersion = tls.VersionTLS12
	b := &backend{authorize: authorize, deliver: deliver, attempts: map[string]window{}, sends: map[string]window{}}
	srv := smtp.NewServer(b)
	srv.TLSConfig = cfg
	srv.MaxMessageBytes = MaxMessageBytes
	srv.MaxRecipients = 51
	srv.ReadTimeout = 30 * time.Second
	srv.WriteTimeout = 30 * time.Second
	srv.MaxLineLength = 2000
	// Suppress library logs: remote addresses and errors may contain client data.
	srv.ErrorLog = discardLogger{}
	return srv, nil
}

type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}
func (discardLogger) Println(...any)        {}
func (b *backend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	remote := "unknown"
	if c != nil {
		if addr := c.Conn(); addr != nil {
			remote = addr.RemoteAddr().String()
		}
	}
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	return &session{b: b, conn: c, remote: remote}, nil
}

type session struct {
	b                              *backend
	conn                           *smtp.Conn
	remote, tenant, workspace, key string
	recipients                     []string
}

func (s *session) AuthMechanisms() []string { return []string{sasl.Plain} }
func (s *session) Auth(mech string) (sasl.Server, error) {
	if mech != sasl.Plain {
		return nil, smtp.ErrAuthUnknownMechanism
	}
	return sasl.NewPlainServer(func(identity, user, password string) error {
		if s.conn == nil {
			return smtp.ErrAuthFailed
		}
		if _, ok := s.conn.TLSConnectionState(); !ok {
			return smtp.ErrAuthFailed
		}
		s.b.mu.Lock()
		ok := allow(s.b.attempts, s.remote, 30, time.Now())
		s.b.mu.Unlock()
		if !ok {
			return smtp.ErrAuthFailed
		}
		parts := strings.Split(user, "/")
		if identity != "" && identity != user || len(parts) != 2 || !scopePattern.MatchString(parts[0]) || !scopePattern.MatchString(parts[1]) || !strings.HasPrefix(password, "flq_") || len(password) != 47 {
			return smtp.ErrAuthFailed
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if !s.b.authorize(ctx, parts[0], parts[1], password) {
			return smtp.ErrAuthFailed
		}
		s.tenant, s.workspace, s.key = parts[0], parts[1], password
		return nil
	}), nil
}
func (s *session) Reset()        { s.recipients = nil }
func (s *session) Logout() error { s.key = ""; s.Reset(); return nil }
func (s *session) Mail(_ string, _ *smtp.MailOptions) error {
	if s.key == "" || s.conn == nil {
		return smtp.ErrAuthRequired
	}
	if _, ok := s.conn.TLSConnectionState(); !ok {
		return smtp.ErrAuthRequired
	}
	s.Reset()
	return nil
}
func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	if s.key == "" {
		return smtp.ErrAuthRequired
	}
	to = strings.ToLower(to)
	for _, r := range s.recipients {
		if r == to {
			return &smtp.SMTPError{Code: 550, Message: "Duplicate recipient"}
		}
	}
	if len(s.recipients) >= 51 {
		return &smtp.SMTPError{Code: 452, Message: "Too many recipients"}
	}
	s.recipients = append(s.recipients, to)
	return nil
}
func (s *session) Data(r io.Reader) error {
	if s.key == "" || len(s.recipients) == 0 {
		return smtp.ErrAuthRequired
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxMessageBytes+1))
	if err != nil || len(raw) > MaxMessageBytes {
		return &smtp.SMTPError{Code: 552, Message: "Message too large"}
	}
	msg, err := parseMessage(raw, s.recipients)
	if err != nil {
		return &smtp.SMTPError{Code: 554, Message: "Invalid message"}
	}
	// Envelope and content are part of the idempotency key. A repeat with the
	// same Message-ID/content/recipients returns the original queued message.
	h := sha256.New()
	h.Write(raw)
	for _, to := range s.recipients {
		h.Write([]byte{0})
		h.Write([]byte(to))
	}
	msg.IdempotencyKey = "smtp:" + hex.EncodeToString(h.Sum(nil))
	s.b.mu.Lock()
	ok := allow(s.b.sends, s.tenant+"/"+s.workspace, 60, time.Now())
	s.b.mu.Unlock()
	if !ok {
		return &smtp.SMTPError{Code: 451, Message: "Rate limit exceeded"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if !s.b.authorize(ctx, s.tenant, s.workspace, s.key) {
		return smtp.ErrAuthFailed
	}
	if err = s.b.deliver(ctx, s.tenant, s.workspace, s.key, msg); err != nil {
		return &smtp.SMTPError{Code: 451, Message: "Submission unavailable"}
	}
	return nil
}
