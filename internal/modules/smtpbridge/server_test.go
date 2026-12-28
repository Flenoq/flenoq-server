package smtpbridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const tenant = "00000000-0000-0000-0000-000000000001"
const workspace = "00000000-0000-0000-0000-000000000002"

var key = "flq_" + strings.Repeat("x", 43)

func TestParseMessage(t *testing.T) {
	raw := "To: to@example.com\r\nCc: cc@example.com\r\nReply-To: reply@example.com\r\nSubject: Hello\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n" +
		"--x\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello</p>\r\n" +
		"--x\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=file.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString([]byte("pdf")) + "\r\n--x--\r\n"
	msg, err := parseMessage([]byte(raw), []string{"to@example.com", "cc@example.com", "hidden@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if msg.To != "to@example.com" || msg.Subject != "Hello" || len(msg.Envelope.CC) != 1 || len(msg.Envelope.BCC) != 1 || len(msg.Envelope.Attachments) != 1 || string(msg.Envelope.Attachments[0].Data) != "pdf" {
		t.Fatalf("invalid message %+v", msg)
	}
	if _, err = parseMessage([]byte(raw), []string{"hidden@example.com"}); err == nil {
		t.Fatal("Bcc promoted to To")
	}
	plain := "To: to@example.com\r\nSubject: Plain\r\n\r\n<script>alert(1)</script>"
	msg, err = parseMessage([]byte(plain), []string{"to@example.com"})
	if err != nil || strings.Contains(msg.HTML, "<script>") {
		t.Fatalf("unsafe plain: %v %s", err, msg.HTML)
	}
}
func TestSMTPStartTLS(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	defer certServer.Close()
	pool := x509.NewCertPool()
	pool.AddCert(certServer.Certificate())
	var allowed atomic.Bool
	allowed.Store(true)
	var deliveries atomic.Int32
	server, err := New(&tls.Config{Certificates: certServer.TLS.Certificates}, func(_ context.Context, tnt, ws, k string) bool {
		return allowed.Load() && tnt == tenant && ws == workspace && k == key
	}, func(_ context.Context, tnt, ws, k string, msg Message) error {
		if tnt != tenant || ws != workspace || k != key || msg.To != "to@example.com" || !strings.HasPrefix(msg.IdempotencyKey, "smtp:") {
			t.Error("wrong delivery")
		}
		deliveries.Add(1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() {
		server.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("server did not stop")
		}
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := smtp.NewClient(conn, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.Mail("sender@example.com"); err == nil {
		t.Fatal("unauthenticated MAIL accepted")
	}
	if err = client.StartTLS(&tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}); err != nil {
		t.Fatal(err)
	}
	if err = client.Auth(smtp.PlainAuth("", tenant+"/"+workspace, key, "127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	send := func() error {
		if err := client.Mail("sender@example.com"); err != nil {
			return err
		}
		if err := client.Rcpt("to@example.com"); err != nil {
			return err
		}
		w, err := client.Data()
		if err != nil {
			return err
		}
		if _, err = w.Write([]byte("To: to@example.com\r\nSubject: Hello\r\n\r\nHi")); err != nil {
			return err
		}
		return w.Close()
	}
	if err = send(); err != nil {
		t.Fatal(err)
	}
	allowed.Store(false)
	if err = send(); err == nil {
		t.Fatal("revoked key accepted")
	}
	if deliveries.Load() != 1 {
		t.Fatal("unexpected deliveries")
	}
}
func TestRequiresTLSConfiguration(t *testing.T) {
	if _, err := New(nil, func(context.Context, string, string, string) bool { return true }, func(context.Context, string, string, string, Message) error { return nil }); err == nil {
		t.Fatal("missing TLS accepted")
	}
}
