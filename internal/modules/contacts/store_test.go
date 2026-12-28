package contacts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestNormalizeEmail(t *testing.T) {
	for _, tc := range []struct {
		in, out string
		ok      bool
	}{
		{" Ana@Example.COM ", "ana@example.com", true}, {"Ana <a@example.com>", "", false},
		{"a@example.com\r\nBcc: b@example.com", "", false}, {"not-an-email", "", false},
	} {
		got, e := NormalizeEmail(tc.in)
		if (e == nil) != tc.ok || got != tc.out {
			t.Errorf("%q => %q %v", tc.in, got, e)
		}
	}
}
func TestContactsPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_contacts_%d", time.Now().UnixNano())
	ident := pgx.Identifier{name}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE DATABASE "+ident); e != nil {
		t.Fatal(e)
	}
	defer func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)") }()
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
	conn, e := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if e != nil {
		t.Fatal(e)
	}
	e = database.Migrate(ctx, conn, "workspace")
	conn.Close(ctx)
	if e != nil {
		t.Fatal(e)
	}
	vault, _ := secrets.New("a", map[string][]byte{"a": make([]byte, 32)})
	s := Store{Vault: vault}
	ws := "workspace-a"
	list, e := s.SaveList(ctx, db, "", "News", true)
	if e != nil {
		t.Fatal(e)
	}
	private, e := s.SaveList(ctx, db, "", "Private", false)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.Upsert(ctx, db, "A@Example.com", map[string]any{"first_name": "Ana", "custom": map[string]any{"score": 1.0}})
	if e != nil {
		t.Fatal(e)
	}
	testIdentifiedVisits(t, db, s, c.ID)
	testContactImport(t, db, s)
	c2, e := s.Upsert(ctx, db, "a@example.com", map[string]any{"first_name": nil})
	if e != nil || c.ID != c2.ID || c2.Profile.FirstName != "" {
		t.Fatal("merge failed", e)
	}
	if e = s.SetSubscription(ctx, db, ws, c.ID, list.ID, "subscribed", "import-consent"); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "INSERT INTO delivery_domain(singleton,domain,challenge,verified_at) VALUES(true,'track.example.com','proof',now())"); e != nil {
		t.Fatal(e)
	}
	link, e := s.UnsubscribeLink(ctx, db, "https://mail.example", ws, c.ID, list.ID)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(link, "https://track.example.com/") {
		t.Fatal("verified domain not used")
	}
	if _, e = db.Exec(ctx, "DELETE FROM delivery_domain"); e != nil {
		t.Fatal(e)
	}
	token := regexp.MustCompile(`token=([A-Za-z0-9_-]+)`).FindStringSubmatch(link)[1]
	if e = s.OneClick(ctx, db, ws, token); e != nil {
		t.Fatal(e)
	}
	if e = s.OneClick(ctx, db, ws, token); !errors.Is(e, ErrConsent) {
		t.Fatal("token replay accepted", e)
	}
	if _, e = s.Upsert(ctx, db, c.Email, nil); e != nil {
		t.Fatal(e)
	}
	sub, e := s.Subscriptions(ctx, db, c.ID)
	if e != nil || sub[0]["status"] != "unsubscribed" {
		t.Fatal("upsert reactivated", e)
	}
	// A snapshot must not reveal event-derived membership without events:read.
	if _, e = db.Exec(ctx, `INSERT INTO contact_business_events(contact_id,name,request_hash) VALUES($1,'purchase',decode('00','hex'))`, c.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO contact_segments(name,rules) VALUES('Purchasers','{"field":"event","op":"exists","event":"purchase"}')`); e != nil {
		t.Fatal(e)
	}
	for _, access := range []TimelineAccess{{Segments: true}, {Segments: true, Events: true}} {
		timeline, _, err := s.UnifiedTimeline(ctx, db, c.ID, access)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, event := false, false
		for _, entry := range timeline {
			if entry.Kind == "segment.membership.snapshot" {
				snapshot = true
			}
			if entry.Kind == "event.purchase" {
				event = true
			}
		}
		if snapshot != access.Events || event != access.Events {
			t.Fatalf("incorrect timeline authorization: %+v", access)
		}
	}
	if _, e = db.Exec(ctx, `INSERT INTO contact_segments(name,rules) SELECT 'cap-test-'||n,'{"field":"email","op":"contains","value":"example"}'::jsonb FROM generate_series(1,201) n`); e != nil {
		t.Fatal(e)
	}
	timeline, truncated, err := s.UnifiedTimeline(ctx, db, c.ID, TimelineAccess{Segments: true, Events: true})
	if err != nil || !truncated || len(timeline) > 200 {
		t.Fatalf("expected bounded timeline: %d %v %v", len(timeline), truncated, err)
	}
	testTimelinePagination(t, db, s, c.ID)
	if _, e = db.Exec(ctx, "DELETE FROM contact_segments WHERE name LIKE 'cap-test-%'"); e != nil {
		t.Fatal(e)
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if e = enqueueLink(ctx, tx, c.Email, "Private subject", "https://mail.example/private", "erase-test"); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	if e = s.Delete(ctx, db, ws, c.ID); e != nil {
		t.Fatal(e)
	}
	var recipient, subject, status string
	var jobs int
	if e = db.QueryRow(ctx, "SELECT recipient,subject,status FROM messages WHERE recipient='erased@invalid' LIMIT 1").Scan(&recipient, &subject, &status); e != nil || subject != "[erased]" || status != "discarded" {
		t.Fatal("message not erased", e)
	}
	if e = db.QueryRow(ctx, "SELECT count(*) FROM delivery_jobs").Scan(&jobs); e != nil || jobs != 0 {
		t.Fatal("queued job retained", e)
	}
	c, e = s.Upsert(ctx, db, c.Email, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.SetSubscription(ctx, db, ws, c.ID, list.ID, "subscribed", "import"); !errors.Is(e, ErrConsent) {
		t.Fatal("deleted contact reactivated", e)
	}
	if e = s.RequestLink(ctx, db, "https://mail.example", ws, c.Email, private.ID, "confirm"); e != nil {
		t.Fatal(e)
	}
	var count int
	if e = db.QueryRow(ctx, "SELECT count(*) FROM contact_tokens WHERE purpose='confirm'").Scan(&count); e != nil || count != 0 {
		t.Fatal("private list exposed", e)
	}
	if e = s.RequestLink(ctx, db, "https://mail.example", ws, c.Email, list.ID, "confirm"); e != nil {
		t.Fatal(e)
	}
	var body string
	if e = db.QueryRow(ctx, "SELECT html FROM messages WHERE idempotency_key LIKE 'contact-link:%' ORDER BY created_at DESC LIMIT 1").Scan(&body); e != nil {
		t.Fatal(e)
	}
	without, e := s.Timeline(ctx, db, c.ID, false)
	if e != nil {
		t.Fatal(e)
	}
	for _, event := range without {
		if event["source"] == "messaging" {
			t.Fatal("message metadata leaked")
		}
	}
	with, e := s.Timeline(ctx, db, c.ID, true)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, event := range with {
		if event["source"] == "messaging" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing authorized message timeline")
	}
	tok := regexp.MustCompile(`token=([A-Za-z0-9_-]+)`).FindStringSubmatch(html.UnescapeString(body))[1]
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- s.Confirm(ctx, db, ws, tok) }()
	}
	wg.Wait()
	close(results)
	success := 0
	for e := range results {
		if e == nil {
			success++
		} else if !errors.Is(e, ErrConsent) {
			t.Fatal(e)
		}
	}
	if success != 1 {
		t.Fatalf("confirmation successes %d", success)
	}
	if e = s.RequestLink(ctx, db, "https://mail.example", ws, c.Email, "", "preferences"); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "SELECT html FROM messages WHERE subject='Manage email preferences' ORDER BY created_at DESC LIMIT 1").Scan(&body); e != nil {
		t.Fatal(e)
	}
	tok = regexp.MustCompile(`token=([A-Za-z0-9_-]+)`).FindStringSubmatch(html.UnescapeString(body))[1]
	pref, e := s.Preferences(ctx, db, ws, tok, "unsubscribe_all", "")
	if e != nil {
		t.Fatal(e)
	}
	next := pref["token"].(string)
	if _, e = s.Preferences(ctx, db, ws, tok, "view", ""); !errors.Is(e, ErrConsent) {
		t.Fatal("preference replay accepted")
	}
	if _, e = s.Preferences(ctx, db, ws, next, "subscribe", private.ID); !errors.Is(e, ErrConsent) {
		t.Fatal("private subscribe accepted")
	}
	pref, e = s.Preferences(ctx, db, ws, next, "subscribe", list.ID)
	if e != nil {
		t.Fatal("verified resubscribe failed", e)
	}
	pref, e = s.Preferences(ctx, db, ws, pref["token"].(string), "tracking_on", "")
	if e != nil || pref["tracking_allowed"] != true {
		t.Fatal("tracking consent", e)
	}
	pref, e = s.Preferences(ctx, db, ws, pref["token"].(string), "tracking_off", "")
	if e != nil || pref["tracking_allowed"] != false {
		t.Fatal("tracking revoke", e)
	}
	hashes := s.fingerprints(ws, c.Email)
	if _, e = db.Exec(ctx, "INSERT INTO contact_exclusions(email_hash,scope,reason) VALUES($1,'*','complaint') ON CONFLICT(email_hash,scope) DO UPDATE SET reason='complaint'", hashes[0]); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Preferences(ctx, db, ws, pref["token"].(string), "unsubscribe_all", ""); e != nil {
		t.Fatal(e)
	}
	var reason string
	if e = db.QueryRow(ctx, "SELECT reason FROM contact_exclusions WHERE email_hash=$1 AND scope='*'", hashes[0]).Scan(&reason); e != nil || reason != "complaint" {
		t.Fatal("complaint overwritten", reason, e)
	}
	var profile map[string]any
	raw, _ := json.Marshal(c.Profile)
	_ = json.Unmarshal(raw, &profile)
}
