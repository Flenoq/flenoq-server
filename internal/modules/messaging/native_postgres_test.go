package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestNativeProviderRolesPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	name := fmt.Sprintf("test_native_roles_%d", os.Getpid())
	ident := pgx.Identifier{name}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conn, err := db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = database.Migrate(ctx, conn.Conn(), "workspace")
	conn.Release()
	if err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	s := Service{Vault: vault}
	in := ProviderInput{Name: "transactional", SMTPConfig: SMTPConfig{Type: "sendgrid", From: "a@example.com"}, Password: "private"}
	a, err := s.SaveProvider(ctx, db, "ws", "", in)
	if err != nil {
		t.Fatal(err)
	}
	in.Name = "marketing"
	in.Type = "postmark"
	b, err := s.SaveProvider(ctx, db, "ws", "", in)
	if err != nil {
		t.Fatal(err)
	}
	if err = SetProviderPurpose(ctx, db, b, "marketing"); err != nil {
		t.Fatal(err)
	}
	if id, err := DefaultProviderForPurpose(ctx, db, "marketing"); err != nil || id != b {
		t.Fatalf("marketing %s %v", id, err)
	}
	if id, err := DefaultProviderForPurpose(ctx, db, "transactional"); err != nil || id != a {
		t.Fatalf("transactional %s %v", id, err)
	}
	if err = DeleteProvider(ctx, db, b); !errors.Is(err, ErrProviderConflict) {
		t.Fatalf("role delete %v", err)
	}
	in.Password = ""
	in.Type = "sparkpost"
	if _, err = s.SaveProvider(ctx, db, "ws", b, in); !errors.Is(err, ErrProviderConflict) {
		t.Fatalf("credential reuse %v", err)
	}
	view, err := GetProvider(ctx, db, b)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "private") {
		t.Fatal("secret leaked")
	}
	var sealed []byte
	if err = db.QueryRow(ctx, "SELECT secret FROM smtp_providers WHERE id=$1", b).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "private") {
		t.Fatal("secret stored in plaintext")
	}
	if err = SetProviderPurpose(ctx, db, a, "unknown"); !errors.Is(err, ErrProviderInvalid) {
		t.Fatalf("invalid purpose %v", err)
	}

	// Native callbacks must match both provider and recipient; repeated events
	// are harmless, and altered Mailgun token replays are rejected.
	var eventMessage string
	if err = db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,provider_id) VALUES('native-event-test','x'::bytea,'victim@example.com','test','body',$1) RETURNING id`, a).Scan(&eventMessage); err != nil {
		t.Fatal(err)
	}
	ev := nativeEvent{ID: eventMessage, Email: "victim@example.com", Kind: "hard_bounce", Source: "event-1", At: time.Now(), Hash: []byte("hash")}
	if err = s.applyNativeEvents(ctx, db, "ws", b, []nativeEvent{ev}, nil, []byte("body")); err != nil {
		t.Fatal(err)
	}
	var delivery string
	if err = db.QueryRow(ctx, "SELECT delivery_status FROM messages WHERE id=$1", eventMessage).Scan(&delivery); err != nil || delivery != "unobserved" {
		t.Fatalf("cross-provider status %s %v", delivery, err)
	}
	if err = s.applyNativeEvents(ctx, db, "ws", a, []nativeEvent{ev}, []byte("token"), []byte("body")); err != nil {
		t.Fatal(err)
	}
	if err = s.applyNativeEvents(ctx, db, "ws", a, []nativeEvent{ev}, []byte("token"), []byte("body")); err != nil {
		t.Fatal(err)
	}
	if err = s.applyNativeEvents(ctx, db, "ws", a, []nativeEvent{ev}, []byte("token"), []byte("altered")); !errors.Is(err, errNativeEvent) {
		t.Fatalf("altered replay %v", err)
	}
	if err = db.QueryRow(ctx, "SELECT delivery_status FROM messages WHERE id=$1", eventMessage).Scan(&delivery); err != nil || delivery != "hard_bounce" {
		t.Fatalf("status %s %v", delivery, err)
	}

	// Verification is never inferred from an existing provider.
	if err = SaveSenderPolicy(ctx, db, SenderPolicy{RequireVerified: true}); !errors.Is(err, ErrSenderConflict) {
		t.Fatalf("unverified activation %v", err)
	}
	sender, err := CreateSender(ctx, db, SenderInput{Email: "a@example.com", Selector: "mail"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "UPDATE senders SET ownership_ok=true,spf_ok=true,dkim_ok=true,dmarc_ok=true,checked_at=now() WHERE id=$1", sender.ID); err != nil {
		t.Fatal(err)
	}
	if err = SaveSenderPolicy(ctx, db, SenderPolicy{RequireVerified: true}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := senderAllowed(ctx, tx, "Sender <a@example.com>")
	if err != nil || !allowed {
		t.Fatalf("verified sender %v %v", allowed, err)
	}
	allowed, err = senderAllowed(ctx, tx, "other@example.com")
	if err != nil || allowed {
		t.Fatalf("unverified sender %v %v", allowed, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "UPDATE senders SET checked_at=now()-interval '31 days' WHERE id=$1", sender.ID); err != nil {
		t.Fatal(err)
	}
	tx, err = db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err = senderAllowed(ctx, tx, "a@example.com")
	if err != nil || allowed {
		t.Fatalf("expired sender %v %v", allowed, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = SaveSenderPolicy(ctx, db, SenderPolicy{}); err != nil {
		t.Fatal(err)
	}
	if err = SaveBrand(ctx, db, WorkspaceBrand{Name: "Example", LogoURL: "https://example.com/logo.png", PrimaryColor: "#123abc"}); err != nil {
		t.Fatal(err)
	}
	if err = SaveBrand(ctx, db, WorkspaceBrand{LogoURL: "javascript:alert(1)"}); !errors.Is(err, ErrSenderInvalid) {
		t.Fatalf("unsafe brand %v", err)
	}
	// A database error while resolving the provider must abort the attempt
	// without treating the aborted transaction as an unconfigured provider.
	var msg string
	if err = db.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html) VALUES('sql-error-test','x'::bytea,'a@example.com','test','body') RETURNING id`).Scan(&msg); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO delivery_jobs(message_id) VALUES($1)", msg); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "ALTER TABLE provider_roles RENAME TO unavailable_provider_roles"); err != nil {
		t.Fatal(err)
	}
	if err = s.ProcessOne(ctx, db, "ws"); err == nil {
		t.Fatal("expected provider query error")
	}
	var status string
	if err = db.QueryRow(ctx, "SELECT status FROM messages WHERE id=$1", msg).Scan(&status); err != nil || status != "queued" {
		t.Fatalf("status %s %v", status, err)
	}
	if _, err = db.Exec(ctx, "ALTER TABLE unavailable_provider_roles RENAME TO provider_roles"); err != nil {
		t.Fatal(err)
	}

}
