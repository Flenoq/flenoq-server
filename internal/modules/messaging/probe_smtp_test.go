package messaging

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProbeSMTPUnreachable(t *testing.T) {
	err := probeSMTP(context.Background(), SMTPConfig{Host: "127.0.0.1", Port: 1, From: "a@example.test", TLS: "starttls"}, "")
	assertProbe(t, err, "smtp_unreachable", "")
}

func TestProbeSMTPStartTLSUnavailable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go servePlainSMTP(ln, false, false)
	err = probeSMTP(context.Background(), smtpConfig(t, ln, "starttls", ""), "")
	assertProbe(t, err, "smtp_starttls_unavailable", "")
}

func TestProbeSMTPAuthFailed(t *testing.T) {
	ln, roots := startTLSSMTP(t, true)
	password := "super-secret-password"
	err := probeSMTPTLS(context.Background(), smtpConfig(t, ln, "starttls", "mailer"), password, roots)
	assertProbe(t, err, "smtp_auth_failed", password)
}

func TestProbeSMTPAuthOK(t *testing.T) {
	ln, roots := startTLSSMTP(t, false)
	if err := probeSMTPTLS(context.Background(), smtpConfig(t, ln, "starttls", "mailer"), "ok-secret", roots); err != nil {
		t.Fatal(err)
	}
}

func smtpConfig(t *testing.T, ln net.Listener, tlsMode, username string) SMTPConfig {
	t.Helper()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	return SMTPConfig{Host: "127.0.0.1", Port: n, Username: username, From: "a@example.test", TLS: tlsMode}
}

func assertProbe(t *testing.T, err error, code, secret string) {
	t.Helper()
	var probe ProviderProbeError
	if !errors.As(err, &probe) || probe.Code != code || !errors.Is(err, ErrProviderConnection) {
		t.Fatalf("got %v, want %s", err, code)
	}
	if secret != "" && strings.Contains(err.Error(), secret) {
		t.Fatal("probe error leaked a credential")
	}
}

func servePlainSMTP(ln net.Listener, starttls, rejectAuth bool) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	tp := textproto.NewConn(conn)
	_ = tp.PrintfLine("220 test")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(line, "EHLO"):
			if starttls {
				_ = tp.PrintfLine("250-test")
				_ = tp.PrintfLine("250 STARTTLS")
			} else {
				_ = tp.PrintfLine("250 test")
			}
		case line == "STARTTLS":
			_ = tp.PrintfLine("454 TLS unavailable")
		case strings.HasPrefix(line, "AUTH"):
			if rejectAuth {
				_ = tp.PrintfLine("535 5.7.8 authentication failed")
			} else {
				_ = tp.PrintfLine("235 ok")
			}
		default:
			_ = tp.PrintfLine("250 ok")
		}
	}
}

func startTLSSMTP(t *testing.T, rejectAuth bool) (net.Listener, *x509.CertPool) {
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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				_ = tp.PrintfLine("250-test")
				_ = tp.PrintfLine("250-STARTTLS")
				_ = tp.PrintfLine("250 AUTH PLAIN")
			case line == "STARTTLS":
				_ = tp.PrintfLine("220 ready")
				secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
				if err = secure.Handshake(); err != nil {
					return
				}
				conn = secure
				tp = textproto.NewConn(conn)
			case strings.HasPrefix(line, "AUTH"):
				if rejectAuth {
					_ = tp.PrintfLine("535 5.7.8 authentication failed")
				} else {
					_ = tp.PrintfLine("235 ok")
				}
			default:
				_ = tp.PrintfLine("250 ok")
			}
		}
	}()
	return ln, roots
}
