package messaging

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestNotificationValidation(t *testing.T) {
	valid := Notification{Key: "password_reset", TemplateVersionID: "11111111-1111-1111-1111-111111111111", RequiredVariables: []string{"name"}}
	if !validNotification(valid) {
		t.Fatal("valid definition rejected")
	}
	for _, key := range []string{"", "../other", "UPPER", "a/b", strings.Repeat("a", 65)} {
		n := valid
		n.Key = key
		if validNotification(n) {
			t.Errorf("accepted key %q", key)
		}
	}
	for _, vars := range [][]string{{"name", "name"}, {"bad.key"}, {""}} {
		n := valid
		n.RequiredVariables = vars
		if validNotification(n) {
			t.Errorf("accepted variables %v", vars)
		}
	}
}

func TestNotificationsPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_notifications_%d", time.Now().UnixNano())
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
	first, e := SaveTemplate(ctx, db, "", TemplateInput{Name: "Reset", Subject: "Hi {{.name}}", HTML: "<p>{{.name}}</p>"})
	if e != nil {
		t.Fatal(e)
	}
	n := Notification{Key: "reset", TemplateVersionID: first["version_id"], RequiredVariables: []string{"name"}, Enabled: true}
	if e = SaveNotification(ctx, db, n); e != nil {
		t.Fatal(e)
	}
	if _, e = resolveNotification(ctx, db, "reset", nil); e == nil {
		t.Fatal("missing variable accepted")
	}
	if _, e = resolveNotification(ctx, db, "missing", map[string]string{"name": "test"}); e == nil {
		t.Fatal("unknown definition accepted")
	}
	list, e := ListNotifications(ctx, db)
	if e != nil || len(list) != 1 {
		t.Fatal("list failed", e)
	}
	send := func(key, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/messages", strings.NewReader(body))
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		(&Service{}).send(w, r, db, "workspace")
		return w
	}
	body := `{"to":"test@example.test","notification_id":"reset","variables":{"name":"<test>"}}`
	w := send("stable", body)
	if w.Code != 202 {
		t.Fatalf("send: %d %s", w.Code, w.Body.String())
	}
	var result map[string]string
	if json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatal("invalid result")
	}
	var version, html string
	if e = db.QueryRow(ctx, "SELECT template_version_id,html FROM messages WHERE id=$1", result["id"]).Scan(&version, &html); e != nil || version != first["version_id"] || strings.Contains(html, "<test>") {
		t.Fatal("snapshot or escaping failed", e)
	}
	n.Enabled = false
	if e = SaveNotification(ctx, db, n); e != nil {
		t.Fatal(e)
	}
	if w = send("stable", body); w.Code != 202 {
		t.Fatalf("replay after disable: %d", w.Code)
	}
	if w = send("other", body); w.Code != 400 {
		t.Fatalf("disabled: %d", w.Code)
	}
	if w = send("stable", strings.Replace(body, "<test>", "different", 1)); w.Code != 409 {
		t.Fatalf("conflict: %d", w.Code)
	}
	if w = send("ambiguous", `{"to":"test@example.test","notification_id":"reset","subject":"x","html":"x"}`); w.Code != 400 {
		t.Fatalf("ambiguous: %d", w.Code)
	}
	// Secondary recipients are persisted but never returned by status endpoints.
	vault, _ := secrets.New("test", map[string][]byte{"test": make([]byte, 32)})
	contact, e := (contacts.Store{Vault: vault}).Upsert(ctx, db, "hidden@example.test", map[string]any{})
	if e != nil {
		t.Fatal(e)
	}
	w = send("envelope", `{"to":"primary@example.test","subject":"Hello","html":"Hi","cc":["copy@example.test"],"bcc":["hidden@example.test"],"reply_to":"reply@example.test","attachments":[{"name":"doc.pdf","content_type":"application/pdf","data":"cGRm"}]}`)
	if w.Code != 202 {
		t.Fatalf("envelope: %d %s", w.Code, w.Body.String())
	}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatal("invalid result")
	}
	envelopeID := result["id"]
	var cc, bcc []string
	var reply string
	var files []byte
	if e = db.QueryRow(ctx, "SELECT cc,bcc,reply_to,attachments FROM messages WHERE id=$1", envelopeID).Scan(&cc, &bcc, &reply, &files); e != nil || len(cc) != 1 || len(bcc) != 1 || reply != "reply@example.test" {
		t.Fatal("envelope not stored", e)
	}
	out, e := ReadMessage(ctx, db, envelopeID)
	if e != nil || strings.Contains(fmt.Sprint(out), "hidden") {
		t.Fatal("status disclosed bcc")
	}
	if fmt.Sprint(out["recipient"]) == "" || fmt.Sprint(out["subject"]) == "" || fmt.Sprint(out["created_at"]) == "" {
		t.Fatal("message detail omitted recipient, subject or date")
	}
	if _, ok := out["failure_code"]; !ok {
		t.Fatal("message detail omitted failure_code")
	}
	history, code := ReadHistory(ctx, db, "", "", "", "")
	if code == 200 {
		filtered, filterCode := ReadHistory(ctx, db, "", "", "reset", "")
		encodedFilter, _ := json.Marshal(filtered)
		if filterCode != 200 || !strings.Contains(string(encodedFilter), `"notification_key":"reset"`) || strings.Contains(string(encodedFilter), "primary@example.test") {
			t.Fatal("notification history filter failed", filterCode, string(encodedFilter))
		}
		other, otherCode := ReadHistory(ctx, db, "", "", "", "other")
		encodedOther, _ := json.Marshal(other)
		if otherCode != 200 || !strings.Contains(string(encodedOther), "primary@example.test") || strings.Contains(string(encodedOther), `"notification_key":"reset"`) {
			t.Fatal("origin history filter failed", otherCode, string(encodedOther))
		}
	}
	encoded, _ := json.Marshal(history)
	if code != 200 || strings.Contains(string(encoded), "hidden") || !strings.Contains(string(encoded), `"recipient"`) || !strings.Contains(string(encoded), `"subject"`) {
		t.Fatal("history omitted metadata or disclosed bcc", code, string(encoded))
	}
	// Erasure must remove copies, attachments and pending delivery for any recipient.
	if e = (contacts.Store{Vault: vault}).Delete(ctx, db, "workspace", contact.ID); e != nil {
		t.Fatal(e)
	}
	var status string
	if e = db.QueryRow(ctx, "SELECT status,cc,bcc,reply_to,attachments FROM messages WHERE id=$1", envelopeID).Scan(&status, &cc, &bcc, &reply, &files); e != nil || status != "discarded" || len(cc) != 0 || len(bcc) != 0 || reply != "" || string(files) != "[]" {
		t.Fatal("erasure incomplete", e, status)
	}

	// A suppressed BCC must prevent delivery to everyone, even after enqueue.
	if _, e = db.Exec(ctx, "DELETE FROM delivery_jobs"); e != nil {
		t.Fatal(e)
	}
	w = send("suppressed", `{"to":"primary@example.test","subject":"Hello","html":"Hi","bcc":["hidden@example.test"]}`)
	if w.Code != 202 {
		t.Fatalf("queue: %d", w.Code)
	}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatal("invalid result")
	}
	svc := Service{Vault: vault}
	if e = svc.ProcessOne(ctx, db, "workspace"); e != nil {
		t.Fatal(e)
	}
	var delivery string
	if e = db.QueryRow(ctx, "SELECT status,delivery_status FROM messages WHERE id=$1", result["id"]).Scan(&status, &delivery); e != nil || status != "failed" || delivery != "suppressed" {
		t.Fatal("suppression failed", e, status, delivery)
	}

}
