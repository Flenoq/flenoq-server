package systemmail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func TestSMTPRequiresTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	for _, withTLS := range []bool{false, true} {
		t.Run(fmt.Sprint(withTLS), func(t *testing.T) {
			ln, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer ln.Close()
			done := make(chan string, 1)
			go func() {
				conn, e := ln.Accept()
				if e != nil {
					done <- ""
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				w := bufio.NewWriter(conn)
				_, _ = w.WriteString("220 localhost ESMTP\r\n")
				_ = w.Flush()
				reader := textproto.NewReader(bufio.NewReader(conn))
				secure := false
				for {
					line, e := reader.ReadLine()
					if e != nil {
						done <- ""
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						if withTLS && !secure {
							_, _ = w.WriteString("250-localhost\r\n250 STARTTLS\r\n")
						} else {
							_, _ = w.WriteString("250 localhost\r\n")
						}
					case line == "STARTTLS":
						_, _ = w.WriteString("220 Ready\r\n")
						_ = w.Flush()
						tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
						if tc.Handshake() != nil {
							done <- ""
							return
						}
						secure = true
						reader = textproto.NewReader(bufio.NewReader(tc))
						w = bufio.NewWriter(tc)
						continue
					case strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
						_, _ = w.WriteString("250 OK\r\n")
					case line == "DATA":
						_, _ = w.WriteString("354 Go\r\n")
						_ = w.Flush()
						data, e := reader.ReadDotBytes()
						if e != nil {
							done <- ""
							return
						}
						_, _ = w.WriteString("250 accepted\r\n")
						_ = w.Flush()
						done <- string(data)
						return
					default:
						done <- ""
						return
					}
					_ = w.Flush()
				}
			}()
			svc := &Service{host: "localhost", port: ln.Addr().(*net.TCPAddr).Port, tlsMode: "starttls", from: "system@example.test"}
			err, unknown := svc.sendTLS(context.Background(), "id", payload{"recipient@example.test", "Reset", "hello"}, &tls.Config{ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS12})
			if unknown {
				t.Fatal("unexpected uncertain outcome")
			}
			if withTLS && err != nil {
				t.Fatal(err)
			}
			if !withTLS && err == nil {
				t.Fatal("plaintext accepted")
			}
			select {
			case data := <-done:
				if withTLS && !strings.Contains(data, "hello") {
					t.Fatal("missing message")
				}
			case <-time.After(5 * time.Second):
				t.Fatal(io.ErrNoProgress)
			}
		})
	}
}
