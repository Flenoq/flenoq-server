package segmentation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSegmentationPostgres(t *testing.T) {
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
	name := fmt.Sprintf("flq_segments_%d", time.Now().UnixNano())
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
	cs := contacts.Store{Vault: vault}
	s := Store{}
	c, e := cs.Upsert(ctx, db, "a@example.com", map[string]any{"first_name": "null", "custom": map[string]any{"flag": true, "text": "true", "score": 12.0}})
	if e != nil {
		t.Fatal(e)
	}
	c2, e := cs.Upsert(ctx, db, "b@example.com", map[string]any{"custom": map[string]any{"flag": "true", "text": true, "score": "12"}})
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-40 * 24 * time.Hour)
	value := 10.0
	in := EventInput{ContactID: c.ID, Name: "purchase", OccurredAt: &now, ExternalID: "order-1", Goal: &Goal{Type: "purchase", Value: &value, Currency: "EUR"}}
	var wg sync.WaitGroup
	ids := make(chan string, 12)
	errs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := s.Record(ctx, db, in)
			if err != nil {
				errs <- err
				return
			}
			ids <- v.ID
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	first := ""
	for id := range ids {
		if first == "" {
			first = id
		}
		if id != first {
			t.Fatal("duplicate idempotent event")
		}
	}
	bad := in
	bad.Name = "changed"
	if _, e = s.Record(ctx, db, bad); !errors.Is(e, ErrConflict) {
		t.Fatal("expected conflict", e)
	}
	usd := value * 10
	if _, e = s.Record(ctx, db, EventInput{ContactID: c.ID, Name: "purchase", OccurredAt: &old, Goal: &Goal{Type: "purchase", Value: &usd, Currency: "USD"}}); e != nil {
		t.Fatal(e)
	}
	list, e := cs.SaveList(ctx, db, "", "News", true)
	if e != nil {
		t.Fatal(e)
	}
	if e = cs.SetSubscription(ctx, db, "ws", c.ID, list.ID, "subscribed", "test"); e != nil {
		t.Fatal(e)
	}
	tests := []struct {
		rule  Rule
		count int64
	}{
		{Rule{Field: "custom.flag", Op: "eq", Value: true}, 1},
		{Rule{Field: "custom.text", Op: "eq", Value: "true"}, 1},
		{Rule{Field: "custom.score", Op: "gte", Value: 10.0}, 1},
		{Rule{Field: "first_name", Op: "exists"}, 1},
		{Rule{Field: "email", Op: "eq", Value: "' OR true --"}, 0},
		{Rule{Field: "rfm_monetary", Op: "gte", Value: 50.0, Currency: "EUR"}, 0},
		{Rule{Field: "rfm_monetary", Op: "gte", Value: 50.0, Currency: "USD"}, 1},
		{Rule{Field: "last_activity", Op: "gte", WithinDays: 30}, 1},
		{Rule{Field: "event", Op: "gte", Event: "purchase", WithinDays: 30, Value: 1.0}, 1},
		{Rule{Field: "created_at", Op: "gte", WithinDays: 1}, 2},
		{Rule{Field: "list", Op: "subscribed", ListID: list.ID}, 1},
	}
	for _, tc := range tests {
		n, err := s.Preview(ctx, db, tc.rule)
		if err != nil || n != tc.count {
			t.Errorf("%+v => %d, want %d: %v", tc.rule, n, tc.count, err)
		}
	}
	seg, e := s.Save(ctx, db, "", SegmentInput{Name: "subscribers", Rules: Rule{Field: "list", Op: "subscribed", ListID: list.ID}})
	if e != nil {
		t.Fatal(e)
	}
	page, e := s.EligibleMembers(ctx, db, "ws", seg.ID, "", vault)
	if e != nil || len(page.Items) != 1 {
		t.Fatal(page, e)
	}
	hashes := vault.Fingerprints("contact-exclusion:ws", c.Email)
	if _, e = db.Exec(ctx, "INSERT INTO contact_exclusions(email_hash,scope,reason) VALUES($1,'*','test')", hashes[0]); e != nil {
		t.Fatal(e)
	}
	page, e = s.EligibleMembers(ctx, db, "ws", seg.ID, "", vault)
	if e != nil || len(page.Items) != 0 {
		t.Fatal("suppression failed", page, e)
	}
	events, e := s.Events(ctx, db, c.ID, "")
	if e != nil || len(events.Items) != 2 {
		t.Fatal(events, e)
	}
	if e = cs.Delete(ctx, db, "ws", c.ID); e != nil {
		t.Fatal(e)
	}
	events, e = s.Events(ctx, db, c.ID, "")
	if e != nil || len(events.Items) != 0 {
		t.Fatal("erase failed", events, e)
	}
	_ = c2
}
