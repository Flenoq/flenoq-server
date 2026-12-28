package messaging

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSNSVerification(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	der, e := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	n := snsEnvelope{Type: "Notification", Message: "hello", MessageId: "id", Timestamp: now.UTC().Format(time.RFC3339), TopicArn: "arn:aws:sns:eu-west-1:123456789012:events", SignatureVersion: "2", SigningCertURL: "https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-0123456789abcdef0123456789abcdef.pem"}
	if _, e = snsCertURL(n); e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256([]byte(snsCanonical(n)))
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if e != nil {
		t.Fatal(e)
	}
	n.Signature = base64.StdEncoding.EncodeToString(sig)
	if e = verifySNS(n, cert); e != nil {
		t.Fatal(e)
	}
	n.Message = "tampered"
	if verifySNS(n, cert) == nil {
		t.Fatal("tampered notification accepted")
	}
	for _, u := range []string{"http://sns.eu-west-1.amazonaws.com/a", "https://sns.eu-west-1.amazonaws.com.evil.test/a", "https://127.0.0.1/a", "https://sns.eu-west-1.amazonaws.com@evil.test/a"} {
		n.SigningCertURL = u
		if _, e = snsCertURL(n); e == nil {
			t.Errorf("accepted %s", u)
		}
	}
}
func TestTrackingSafety(t *testing.T) {
	v, _ := secrets.New("a", map[string][]byte{"a": make([]byte, 32)})
	token, hash, e := trackingToken(v, "workspace")
	if e != nil {
		t.Fatal(e)
	}
	got, ok := verifyTrackingToken(v, "workspace", token)
	if !ok || string(got) != string(hash) {
		t.Fatal("valid token rejected")
	}
	if _, ok = verifyTrackingToken(v, "other", token); ok {
		t.Fatal("cross-workspace token accepted")
	}
	for _, u := range []string{"http://example.com/a", "https://evil.test/a", "https://example.com/reset", "https://example.com/a?token=x", "https://user@example.com/a", "https://example.com:443/a"} {
		if safeDestination(u, []string{"example.com"}) {
			t.Errorf("unsafe destination %s", u)
		}
	}
	if !safeDestination("https://example.com/news", []string{"example.com"}) {
		t.Fatal("safe link rejected")
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1", "100.64.0.1", "::ffff:127.0.0.1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Errorf("private IP %s", ip)
		}
	}
}
func TestDeliveryPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	admin, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close(ctx)
	name := fmt.Sprintf("flq_delivery_%d", time.Now().UnixNano())
	ident := pgx.Identifier{name}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE DATABASE "+ident); e != nil {
		t.Fatal(e)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.Database = name
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	conn, e := db.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	e = database.Migrate(ctx, conn.Conn(), "workspace")
	conn.Release()
	if e != nil {
		t.Fatal(e)
	}
	v, _ := secrets.New("a", map[string][]byte{"a": make([]byte, 32)})
	s := Service{Vault: v, Origin: "https://mail.example.test"}
	c, e := (contacts.Store{Vault: v}).Upsert(ctx, db, "user@example.com", map[string]any{})
	if e != nil {
		t.Fatal(e)
	}
	provider, e := s.SaveProvider(ctx, db, "ws", "", ProviderInput{Name: "SES", SMTPConfig: SMTPConfig{Host: "smtp.example.com", Port: 587, From: "a@example.com", TLS: "starttls"}})
	if e != nil {
		t.Fatal(e)
	}
	var message string
	e = db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,provider_id,tracking_requested)
 VALUES('key','x','user@example.com','subject','body',$1,true) RETURNING id`, provider).Scan(&message)
	if e != nil {
		t.Fatal(e)
	}
	settings := TrackingSettings{Opens: true, Clicks: true, Hosts: []string{"example.com"}}
	if e = SaveTrackingSettings(ctx, db, settings); e != nil {
		t.Fatal(e)
	}
	tx, _ := db.Begin(ctx)
	body, e := s.prepareTracking(ctx, tx, "ws", message, c.Email, `<a href="https://example.com/news">news</a>`, true)
	tx.Rollback(ctx)
	if e != nil || strings.Contains(body, "/track/") {
		t.Fatal("tracking without consent", e)
	}
	if e = s.SaveTrackingConsent(ctx, db, c.ID, true, "explicit"); e != nil {
		t.Fatal(e)
	}
	tx, _ = db.Begin(ctx)
	body, e = s.prepareTracking(ctx, tx, "ws", message, c.Email, `<a data-flenoq-track="true" href="https://example.com/news">news</a><a data-flenoq-track="true" href="https://example.com/reset">reset</a>`, true)
	if e != nil || strings.Count(body, "/track/") != 2 || !strings.Contains(body, "https://example.com/reset") {
		t.Fatal("tracking rewrite", body, e)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	topic := "arn:aws:sns:eu-west-1:123456789012:events"
	if e = SaveSESSource(ctx, db, provider, topic); e != nil {
		t.Fatal(e)
	}
	at := time.Now().UTC()
	hash := sha256.Sum256([]byte("event"))
	if e = s.applySESEvent(ctx, db, "ws", provider, topic, "wrong", "n", message, "complaint", c.Email, at, hash[:]); !errors.Is(e, errSNS) {
		t.Fatal("account accepted", e)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.applySESEvent(ctx, db, "ws", provider, topic, "123456789012", "n", message, "complaint", c.Email, at, hash[:])
		}()
	}
	wg.Wait()
	close(errs)
	for e = range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	if e = s.applySESEvent(ctx, db, "ws", provider, topic, "123456789012", "later", message, "delivered", c.Email, at, hash[:]); e != nil {
		t.Fatal(e)
	}
	var status string
	var count int
	if e = db.QueryRow(ctx, "SELECT delivery_status,(SELECT count(*) FROM delivery_events) FROM messages WHERE id=$1", message).Scan(&status, &count); e != nil || status != "complaint" || count != 2 {
		t.Fatal(status, count, e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO delivery_jobs(message_id) VALUES($1)", message); e != nil {
		t.Fatal(e)
	}
	if e = s.ProcessOne(ctx, db, "ws"); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "SELECT delivery_status FROM messages WHERE id=$1", message).Scan(&status); e != nil || status != "suppressed" {
		t.Fatal("suppression not enforced", status, e)
	}
	// A configured provider must be assigned before attempting delivery. Use
	// loopback port 1 so this test never contacts an external SMTP service.
	_, e = s.SaveProvider(ctx, db, "ws", provider, ProviderInput{Name: "Local", SMTPConfig: SMTPConfig{Host: "127.0.0.1", Port: 1, From: "a@example.com", TLS: "starttls"}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO provider_roles(purpose,provider_id) VALUES('transactional',$1)", provider); e != nil {
		t.Fatal(e)
	}
	var queued string
	if e = db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html)
	 VALUES('provider-regression','x','other@example.com','subject','body') RETURNING id`).Scan(&queued); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO delivery_jobs(message_id) VALUES($1)", queued); e != nil {
		t.Fatal(e)
	}
	if e = s.ProcessOne(ctx, db, "ws"); e != nil {
		t.Fatal(e)
	}
	var assigned string
	if e = db.QueryRow(ctx, "SELECT provider_id::text FROM messages WHERE id=$1", queued).Scan(&assigned); e != nil || assigned != provider {
		t.Fatal("provider not assigned", e)
	}
}

func TestSESEventParsing(t *testing.T) {
	id := "11111111-1111-1111-1111-111111111111"
	n := snsEnvelope{Timestamp: time.Now().UTC().Format(time.RFC3339), Message: fmt.Sprintf(`{"notificationType":"Delivery","mail":{"sendingAccountId":"123456789012","headersTruncated":"false","headers":[{"name":"X-Flenoq-Message-ID","value":%q}]},"delivery":{"timestamp":%q,"recipients":["USER@example.com"]}}`, id, time.Now().UTC().Format(time.RFC3339))}
	got, kind, email, _, account, e := parseSESEvent(n)
	if e != nil || got != id || kind != "delivered" || email != "user@example.com" || account != "123456789012" {
		t.Fatal(got, kind, email, account, e)
	}
	n.Message = strings.Replace(n.Message, `"false"`, `"true"`, 1)
	if _, _, _, _, _, e = parseSESEvent(n); e == nil {
		t.Fatal("truncated headers accepted")
	}
}
