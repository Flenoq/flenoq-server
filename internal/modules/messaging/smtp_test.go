package messaging

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSMTP(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan string, 2)
	commands := make(chan string, 40)
	go func() {
		for i := 0; i < 2; i++ {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			tp := textproto.NewConn(conn)
			_ = tp.PrintfLine("220 test")
			for {
				line, e := tp.ReadLine()
				if e != nil {
					conn.Close()
					break
				}
				commands <- line
				if strings.HasPrefix(line, "EHLO") {
					_ = tp.PrintfLine("250 test")
				} else if line == "DATA" {
					_ = tp.PrintfLine("354 send")
					data, e := tp.ReadDotBytes()
					if e != nil {
						return
					}
					received <- string(data)
					_ = tp.PrintfLine("250 accepted")
				} else {
					_ = tp.PrintfLine("250 ok")
				}
			}
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	c := SMTPConfig{Host: "127.0.0.1", Port: n, From: "sender@example.com", TLS: "implicit"}
	if got := deliverMessage(context.Background(), c, "", "to@example.com", "Hello", "<p>Hello</p>", "Hello", roots); got != accepted {
		t.Fatalf("outcome %v", got)
	}
	data := <-received
	if !strings.Contains(data, "Subject: Hello") {
		t.Fatal("missing subject")
	}
	msg, e := mail.ReadMessage(strings.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	kind, params, e := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if e != nil || kind != "multipart/alternative" {
		t.Fatal("missing multipart")
	}
	parts := multipart.NewReader(msg.Body, params["boundary"])
	for _, want := range []string{"text/plain", "text/html"} {
		part, e := parts.NextPart()
		if e != nil {
			t.Fatal(e)
		}
		kind, _, e = mime.ParseMediaType(part.Header.Get("Content-Type"))
		if e != nil || kind != want {
			t.Fatal("invalid MIME part")
		}
		body, e := io.ReadAll(quotedprintable.NewReader(part))
		if e != nil || !strings.Contains(string(body), "Hello") {
			t.Fatal("invalid MIME body")
		}
	}
	if got := deliverEnvelope(context.Background(), c, "", "to@example.com", "Hello", "<p>Hello</p>", "Hello", false, roots, "", Envelope{CC: []string{"cc@example.com"}, BCC: []string{"hidden@example.com"}, ReplyTo: "reply@example.com", Attachments: []Attachment{{Name: "file.pdf", ContentType: "application/pdf", Data: []byte("pdf")}}}); got != accepted {
		t.Fatalf("envelope outcome %v", got)
	}
	second := <-received
	if strings.Contains(second, "hidden@example.com") || !strings.Contains(second, "multipart/mixed") {
		t.Fatal("invalid MIME or bcc leak")
	}
	close(commands)
	var rcpts int
	for command := range commands {
		if strings.HasPrefix(command, "RCPT TO:") {
			rcpts++
		}
	}
	if rcpts != 4 {
		t.Fatalf("expected 4 total recipients, got %d", rcpts)
	}

	if got := classify(&textproto.Error{Code: 450}, true); got != transient {
		t.Fatal("temporary rejection")
	}
	if got := classify(&textproto.Error{Code: 550}, true); got != permanent {
		t.Fatal("permanent rejection")
	}
	if got := classify(net.ErrClosed, true); got != unknown {
		t.Fatal("ambiguous delivery")
	}
}

func TestSMTPLocalName(t *testing.T) {
	if got := smtpLocalNameFrom("https://flenoq.localhost:8443"); got != "flenoq.localhost" {
		t.Fatal(got)
	}
	if got := smtpLocalNameFrom(""); got != "flenoq.local" {
		t.Fatal(got)
	}
	if got := smtpLocalNameFrom("localhost"); got != "flenoq.local" {
		t.Fatal(got)
	}
}

func TestSMTPRequiresFQDNHello(t *testing.T) {
	ln, roots := strictHelloSMTP(t)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	c := SMTPConfig{Host: "127.0.0.1", Port: n, From: "a@example.test", TLS: "implicit"}
	got := attemptSMTP(context.Background(), c, "", "to@example.test", "Hello", "<p>Hello</p>", "", false, roots, "", Envelope{})
	if got.result != accepted {
		t.Fatalf("fqdn hello rejected: %+v", got)
	}
}

func TestSMTPRecipientRejected(t *testing.T) {
	ln, roots := rejectRecipientSMTP(t)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	c := SMTPConfig{Host: "127.0.0.1", Port: n, From: "a@example.test", TLS: "implicit"}
	got := attemptSMTP(context.Background(), c, "", "to@example.test", "Hello", "<p>Hello</p>", "", false, roots, "", Envelope{})
	if got.result != permanent || got.code != "smtp_recipient_rejected" || got.smtp != 550 {
		t.Fatalf("got %+v", got)
	}
}

func strictHelloSMTP(t *testing.T) (net.Listener, *x509.CertPool) {
	return scriptedSMTP(t, true, false)
}
func rejectRecipientSMTP(t *testing.T) (net.Listener, *x509.CertPool) {
	return scriptedSMTP(t, false, true)
}
func scriptedSMTP(t *testing.T, requireFQDN, rejectRecipient bool) (net.Listener, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pair, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tp := textproto.NewConn(conn)
		_ = tp.PrintfLine("220 test")
		hello := ""
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO ") || strings.HasPrefix(line, "HELO "):
				hello = strings.TrimSpace(line[5:])
				_ = tp.PrintfLine("250 test")
			case strings.HasPrefix(line, "RCPT "):
				if requireFQDN && !strings.Contains(hello, ".") {
					_ = tp.PrintfLine("504 5.5.2 <%s>: Helo command rejected: need fully-qualified hostname", hello)
				} else if rejectRecipient {
					_ = tp.PrintfLine("550 5.1.1 recipient rejected")
				} else {
					_ = tp.PrintfLine("250 ok")
				}
			case line == "DATA":
				_ = tp.PrintfLine("354 send")
				if _, err = tp.ReadDotBytes(); err != nil {
					return
				}
				_ = tp.PrintfLine("250 accepted")
			default:
				_ = tp.PrintfLine("250 ok")
			}
		}
	}()
	return ln, roots
}
