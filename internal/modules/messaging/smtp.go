package messaging

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type SMTPConfig struct {
	Type             string `json:"type,omitempty"`
	Region           string `json:"region,omitempty"`
	ConfigurationSet string `json:"configuration_set,omitempty"`
	Domain           string `json:"domain,omitempty"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Username         string `json:"username"`
	From             string `json:"from"`
	TLS              string `json:"tls"`
	RatePerSecond    int    `json:"rate_per_second"`
}

func (c SMTPConfig) Valid() bool {
	if c.Type != "" && c.Type != "smtp" {
		return false
	}
	_, err := mail.ParseAddress(c.From)
	return c.RatePerSecond >= 0 && c.RatePerSecond <= 10000 && c.Host != "" && !strings.ContainsAny(c.Host, "/\\\r\n ") && c.Port > 0 && c.Port <= 65535 && err == nil &&
		(c.TLS == "starttls" || c.TLS == "implicit") && !strings.ContainsAny(c.From+c.Username, "\r\n")
}

type outcome int

const (
	accepted outcome = iota
	transient
	permanent
	unknown
)

func classify(err error, afterData bool) outcome {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		if reply.Code >= 400 && reply.Code < 500 {
			return transient
		}
		if reply.Code >= 500 {
			return permanent
		}
	}
	if afterData {
		return unknown
	}
	return transient
}

type deliveryAttempt struct {
	result outcome
	code   string
	smtp   int
}

func smtpReplyCode(err error) int {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return reply.Code
	}
	return 0
}

func smtpFailure(err error, permanentCode, temporaryCode string, afterData bool) deliveryAttempt {
	result := classify(err, afterData)
	code := permanentCode
	if result == transient {
		code = temporaryCode
	}
	if result == unknown {
		code = "smtp_outcome_unknown"
	}
	return deliveryAttempt{result: result, code: code, smtp: smtpReplyCode(err)}
}

// smtpLocalName must be a fully qualified hostname. Go's SMTP client otherwise
// greets as localhost, and some servers reject that at RCPT.
func smtpLocalName() string {
	return smtpLocalNameFrom(os.Getenv("FLENOQ_PUBLIC_URL"))
}

func smtpLocalNameFrom(origin string) string {
	host := strings.TrimSpace(origin)
	if parsed, err := url.Parse(origin); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	}
	if host == "" || !strings.Contains(host, ".") || strings.ContainsAny(host, " \r\n/") {
		return "flenoq.local"
	}
	return host
}

func greetSMTP(client *smtp.Client) error {
	return client.Hello(smtpLocalName())
}

// deliver requires verified TLS and never returns server responses or credentials.
func deliver(ctx context.Context, c SMTPConfig, password, to, subject, body string, test bool) outcome {
	return deliverTLS(ctx, c, password, to, subject, body, test, nil)
}

func deliverTLS(ctx context.Context, c SMTPConfig, password, to, subject, body string, test bool, roots *x509.CertPool) outcome {
	return deliverParts(ctx, c, password, to, subject, body, "", test, roots, "")
}
func deliverMessage(ctx context.Context, c SMTPConfig, password, to, subject, body, text string, roots *x509.CertPool) outcome {
	return deliverParts(ctx, c, password, to, subject, body, text, false, roots, "")
}
func deliverParts(ctx context.Context, c SMTPConfig, password, to, subject, body, text string, test bool, roots *x509.CertPool, messageID string) outcome {
	return deliverEnvelope(ctx, c, password, to, subject, body, text, test, roots, messageID, Envelope{})
}
func deliverEnvelope(ctx context.Context, c SMTPConfig, password, to, subject, body, text string, test bool, roots *x509.CertPool, messageID string, envelope Envelope) outcome {
	return attemptSMTP(ctx, c, password, to, subject, body, text, test, roots, messageID, envelope).result
}
func attemptSMTP(ctx context.Context, c SMTPConfig, password, to, subject, body, text string, test bool, roots *x509.CertPool, messageID string, envelope Envelope) deliveryAttempt {
	fail := func(code string) deliveryAttempt { return deliveryAttempt{result: permanent, code: code} }
	if !test {
		dest, err := mail.ParseAddress(to)
		if err != nil || normalizeEnvelope(strings.ToLower(dest.Address), &envelope) != nil {
			return fail("smtp_config_invalid")
		}
	}

	if !c.Valid() || strings.ContainsAny(subject, "\r\n") || strings.ContainsAny(to, "\r\n") {
		return fail("smtp_config_invalid")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return fail("smtp_config_invalid")
	}
	if !test {
		if _, err = mail.ParseAddress(to); err != nil {
			return fail("smtp_config_invalid")
		}
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return deliveryAttempt{result: classify(err, false), code: "smtp_unreachable"}
	}
	defer raw.Close()
	deadline := time.Now().Add(20 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = raw.SetDeadline(deadline)
	tlsConfig := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	var conn net.Conn = raw
	if c.TLS == "implicit" {
		secure := tls.Client(raw, tlsConfig)
		if err = secure.HandshakeContext(ctx); err != nil {
			return fail("smtp_tls_failed")
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return smtpFailure(err, "smtp_protocol_failed", "smtp_unreachable", false)
	}
	defer client.Close()
	if err = greetSMTP(client); err != nil {
		return smtpFailure(err, "smtp_helo_rejected", "smtp_temporary", false)
	}
	if c.TLS == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fail("smtp_starttls_unavailable")
		}
		if err = client.StartTLS(tlsConfig); err != nil {
			return fail("smtp_tls_failed")
		}
	}
	if c.Username != "" {
		if err = client.Auth(smtp.PlainAuth("", c.Username, password, c.Host)); err != nil {
			return deliveryAttempt{result: permanent, code: "smtp_auth_failed", smtp: smtpReplyCode(err)}
		}
	}
	if test {
		return deliveryAttempt{result: accepted}
	}
	dest, _ := mail.ParseAddress(to)
	if err = client.Mail(from.Address); err != nil {
		return smtpFailure(err, "smtp_sender_rejected", "smtp_temporary", false)
	}
	if err = client.Rcpt(dest.Address); err != nil {
		return smtpFailure(err, "smtp_recipient_rejected", "smtp_temporary", false)
	}
	for _, recipient := range append(append([]string{}, envelope.CC...), envelope.BCC...) {
		if err = client.Rcpt(recipient); err != nil {
			return smtpFailure(err, "smtp_recipient_rejected", "smtp_temporary", false)
		}
	}
	var encoded []byte
	if len(envelope.CC)+len(envelope.BCC)+len(envelope.Attachments) > 0 || envelope.ReplyTo != "" {
		encoded, err = buildEnvelopeMessage(c.From, to, subject, body, text, messageID, envelope)
		if err != nil {
			return fail("smtp_config_invalid")
		}
	}
	writer, err := client.Data()
	if err != nil {
		return smtpFailure(err, "smtp_rejected", "smtp_temporary", false)
	}
	if encoded != nil {
		if _, err = writer.Write(encoded); err != nil {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
		if err = writer.Close(); err != nil {
			return smtpFailure(err, "smtp_rejected", "smtp_temporary", true)
		}
		return deliveryAttempt{result: accepted}
	}
	headers := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\n", from.String(), dest.String(), mime.QEncoding.Encode("UTF-8", subject))
	if messageID != "" {
		if !validProviderID(messageID) {
			return fail("smtp_config_invalid")
		}
		headers += "X-Flenoq-Message-ID: " + messageID + "\r\n"
	}
	if text == "" {
		if _, err = writer.Write([]byte(headers + "Content-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")); err != nil {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
		encoded := quotedprintable.NewWriter(writer)
		if _, err = encoded.Write([]byte(body)); err != nil {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
		if err = encoded.Close(); err != nil {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
	} else {
		parts := multipart.NewWriter(writer)
		if _, err = writer.Write([]byte(headers + "Content-Type: multipart/alternative; boundary=" + parts.Boundary() + "\r\n\r\n")); err != nil {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
		for _, p := range []struct{ kind, content string }{{"text/plain", text}, {"text/html", body}} {
			h := textproto.MIMEHeader{"Content-Type": {p.kind + "; charset=UTF-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}
			part, e := parts.CreatePart(h)
			if e != nil {
				return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
			}
			encoded := quotedprintable.NewWriter(part)
			if _, e = encoded.Write([]byte(p.content)); e != nil {
				return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
			}
			if e = encoded.Close(); e != nil {
				return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
			}
		}
		if err = parts.Close(); err != nil {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
	}
	if err = writer.Close(); err != nil {
		return smtpFailure(err, "smtp_rejected", "smtp_temporary", true)
	}
	return deliveryAttempt{result: accepted}
}

// probeSMTP checks reachability, TLS and authentication. It never returns
// credentials or the server's reply text.
func probeSMTP(ctx context.Context, c SMTPConfig, password string) error {
	return probeSMTPTLS(ctx, c, password, nil)
}

func probeSMTPTLS(ctx context.Context, c SMTPConfig, password string, roots *x509.CertPool) error {
	if !c.Valid() {
		return ErrProviderInvalid
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return probeError("smtp_unreachable")
	}
	defer raw.Close()
	deadline := time.Now().Add(20 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = raw.SetDeadline(deadline)
	tlsConfig := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	var conn net.Conn = raw
	if c.TLS == "implicit" {
		secure := tls.Client(raw, tlsConfig)
		if err = secure.HandshakeContext(ctx); err != nil {
			return probeError("smtp_tls_failed")
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return probeError("smtp_protocol_failed")
	}
	defer client.Close()
	if err = greetSMTP(client); err != nil {
		return probeError("smtp_protocol_failed")
	}
	if c.TLS == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return probeError("smtp_starttls_unavailable")
		}
		if err = client.StartTLS(tlsConfig); err != nil {
			return probeError("smtp_tls_failed")
		}
	}
	if c.Username != "" {
		if err = client.Auth(smtp.PlainAuth("", c.Username, password, c.Host)); err != nil {
			return probeError("smtp_auth_failed")
		}
	}
	return nil
}
