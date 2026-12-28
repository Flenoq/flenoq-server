package contacts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Run against the migrated workspace database used by TestContactsPostgres.
func testIdentifiedVisits(t *testing.T, db *pgxpool.Pool, s Store, contactID string) {
	t.Helper()
	ctx := context.Background()
	other, err := s.Upsert(ctx, db, "other-visit@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = db.Exec(ctx, "DELETE FROM contacts WHERE id=$1", other.ID) }()
	defer func() { _, _ = db.Exec(ctx, "DELETE FROM web_analytics_events WHERE dedupe_key LIKE 'visit-test-%'") }()
	if _, err = db.Exec(ctx, `INSERT INTO web_analytics_events(session_hash,contact_id,kind,path,referrer_host,goal,dedupe_key)
 VALUES(decode('01','hex'),$1,'pageview','/private/secret','secret.example','secret','visit-test-page'),
 (decode('02','hex'),$1,'conversion','/private/secret','secret.example','secret','visit-test-conversion'),
 (decode('03','hex'),$2,'pageview','/private/secret','secret.example','secret','visit-test-other'),
 (decode('04','hex'),NULL,'pageview','/private/secret','secret.example','secret','visit-test-anonymous')`, contactID, other.ID); err != nil {
		t.Fatal(err)
	}
	check := func(access TimelineAccess, want int) {
		t.Helper()
		entries, _, err := s.UnifiedTimeline(ctx, db, contactID, access)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, entry := range entries {
			if strings.HasPrefix(entry.Kind, "web.") {
				count++
				if entry.Source != "web-analytics" || (entry.Kind != "web.pageview" && entry.Kind != "web.conversion") {
					t.Fatalf("unexpected web entry: %+v", entry)
				}
			}
		}
		raw, err := json.Marshal(entries)
		if err != nil || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "private/") {
			t.Fatalf("sensitive visit data exposed: %s (%v)", raw, err)
		}
		if count != want {
			t.Fatalf("got %d identified visits, want %d", count, want)
		}
	}
	// Identification disabled: even an analytics reader cannot see visits.
	check(TimelineAccess{Analytics: true}, 0)
	if _, err = db.Exec(ctx, "UPDATE web_analytics_settings SET enabled=true,identify_enabled=true WHERE singleton"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = db.Exec(ctx, "UPDATE web_analytics_settings SET enabled=false,identify_enabled=false WHERE singleton")
	}()
	check(TimelineAccess{}, 0)
	check(TimelineAccess{Analytics: true}, 2)
	if _, _, err = s.UnifiedTimeline(ctx, db, "00000000-0000-0000-0000-000000000001", TimelineAccess{Analytics: true}); !errors.Is(err, ErrMissing) {
		t.Fatalf("unknown contact should not expose visits: %v", err)
	}
	if _, err = db.Exec(ctx, `INSERT INTO web_analytics_events(session_hash,contact_id,kind,path,dedupe_key)
 SELECT decode('05','hex'),$1,'pageview','/private/secret','visit-test-cap-'||n FROM generate_series(1,205) n`, contactID); err != nil {
		t.Fatal(err)
	}
	entries, truncated, err := s.UnifiedTimeline(ctx, db, contactID, TimelineAccess{Analytics: true})
	if err != nil || !truncated || len(entries) != 200 {
		t.Fatalf("expected capped timeline: %d %v %v", len(entries), truncated, err)
	}
	// Workspace pools point to separate databases. A contact ID from this
	// workspace must not resolve in another workspace, even with analytics access.
	name := fmt.Sprintf("flq_visit_other_%d", time.Now().UnixNano())
	ident := pgx.Identifier{name}.Sanitize()
	if _, err = db.Exec(ctx, "CREATE DATABASE "+ident); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = db.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)") }()
	cfg := db.Config()
	cfg.ConnConfig.Database = name
	otherDB, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer otherDB.Close()
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	err = database.Migrate(ctx, conn, "workspace")
	_ = conn.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.UnifiedTimeline(ctx, otherDB, contactID, TimelineAccess{Analytics: true}); !errors.Is(err, ErrMissing) {
		t.Fatalf("cross-workspace contact should not resolve: %v", err)
	}
}
