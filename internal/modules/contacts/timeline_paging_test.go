package contacts

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The fixture contains 201 matching segments plus an event-derived segment.
func testTimelinePagination(t *testing.T, db *pgxpool.Pool, s Store, id string) {
	t.Helper()
	ctx := context.Background()
	a := TimelineAccess{Segments: true, Events: true}
	page, next, err := s.TimelinePage(ctx, db, id, a, 17, "", "tenant/workspace")
	if err != nil || len(page) != 17 || next == "" {
		t.Fatalf("first page %d %q %v", len(page), next, err)
	}
	if _, _, err = s.TimelinePage(ctx, db, id, a, 17, next, "another/workspace"); !errors.Is(err, ErrInvalid) {
		t.Fatal("cross-workspace cursor accepted", err)
	}
	if _, _, err = s.TimelinePage(ctx, db, id, TimelineAccess{Segments: true}, 17, next, "tenant/workspace"); !errors.Is(err, ErrInvalid) {
		t.Fatal("changed permissions accepted", err)
	}
	bad := "A" + next[1:]
	if bad == next {
		bad = "B" + next[1:]
	}
	if _, _, err = s.TimelinePage(ctx, db, id, a, 17, bad, "tenant/workspace"); !errors.Is(err, ErrInvalid) {
		t.Fatal("tampered cursor accepted", err)
	}
	seen := map[string]bool{}
	event := false
	for pages := 0; ; pages++ {
		if pages > 100 {
			t.Fatal("pagination did not terminate")
		}
		for _, entry := range page {
			if entry.SegmentID != "" {
				if seen[entry.SegmentID] {
					t.Fatal("duplicate segment", entry.SegmentID)
				}
				seen[entry.SegmentID] = true
			}
			if entry.Kind == "event.purchase" {
				event = true
			}
		}
		if next == "" {
			break
		}
		page, next, err = s.TimelinePage(ctx, db, id, a, 17, next, "tenant/workspace")
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 202 || !event {
		t.Fatalf("missing entries: segments=%d event=%v", len(seen), event)
	}
	if _, err = db.Exec(ctx, `INSERT INTO contact_events(contact_id,kind,source,created_at)
	 SELECT $1,'paging.'||n,'paging-test',now() FROM generate_series(1,5) n`, id); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(ctx, "DELETE FROM contact_events WHERE source='paging-test'")
	page, next, err = s.TimelinePage(ctx, db, id, TimelineAccess{}, 1, "", "tenant/workspace")
	if err != nil || next == "" {
		t.Fatal("missing history cursor", err)
	}
	// New events after the anchor must not shift subsequent pages.
	if _, err = db.Exec(ctx, "INSERT INTO contact_events(contact_id,kind,source) VALUES($1,'paging.late','paging-test')", id); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for n := 0; ; n++ {
		if n > 100 {
			t.Fatal("history pagination did not terminate")
		}
		for _, entry := range page {
			if strings.HasPrefix(entry.Kind, "paging.") {
				if kinds[entry.Kind] {
					t.Fatal("duplicate history row", entry.Kind)
				}
				kinds[entry.Kind] = true
			}
		}
		if next == "" {
			break
		}
		page, next, err = s.TimelinePage(ctx, db, id, TimelineAccess{}, 1, next, "tenant/workspace")
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(kinds) != 5 || kinds["paging.late"] {
		t.Fatalf("history anchor/ties failed: %+v", kinds)
	}
	if _, err = db.Exec(ctx, `UPDATE contact_segments SET rules='{"field":"email","op":"contains","value":"no-match-xyz"}' WHERE name LIKE 'cap-test-%'`); err != nil {
		t.Fatal(err)
	}
	page, next, err = s.TimelinePage(ctx, db, id, TimelineAccess{Segments: true}, 17, "", "tenant/workspace")
	// The 201 nonmatching segments must not be silently skipped.
	if err != nil || len(page) != 0 || next == "" {
		t.Fatalf("expected empty continuation: %d %q %v", len(page), next, err)
	}
}
