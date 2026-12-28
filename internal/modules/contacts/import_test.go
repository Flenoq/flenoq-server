package contacts

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func csvFixture(rows [][]string) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"email", "profile_json"})
	_ = w.WriteAll(rows)
	return b.String()
}

func TestParseContactCSV(t *testing.T) {
	input := csvFixture([][]string{
		{" A@example.com ", `{"first_name":"Ana"}`},
		{"a@example.com", `{}`},
		{"bad", `{}`},
		{"b@example.com", `{"unknown":1}`},
		{"c@example.com"},
		{"d@example.com", `{"first_name":"two\nlines"}`},
	})
	rows, report, err := parseContactCSV(strings.NewReader(input))
	if err != nil || len(rows) != 2 || report.Total != 6 || report.Valid != 2 || report.Duplicates != 1 || len(report.Errors) != 3 || report.Errors[0].Row != 4 || rows[0].email != "a@example.com" {
		t.Fatalf("unexpected parse: %+v %+v %v", rows, report, err)
	}
	for _, bad := range []string{"wrong,header\n", "email,profile_json\na@example.com,\"unterminated"} {
		if _, _, err := parseContactCSV(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted malformed CSV")
		}
	}
	many := make([][]string, 1001)
	for i := range many {
		many[i] = []string{fmt.Sprintf("a%d@example.com", i), `{}`}
	}
	if _, _, err := parseContactCSV(strings.NewReader(csvFixture(many))); err == nil {
		t.Fatal("accepted oversized batch")
	}
}

func testContactImport(t *testing.T, db *pgxpool.Pool, store Store) {
	t.Helper()
	ctx := context.Background()
	s := Service{Store: store}
	input := csvFixture([][]string{{"import@example.com", `{"first_name":"Import"}`}, {"IMPORT@example.com", `{}`}, {"invalid", `{}`}})
	call := func(query string) *httptest.ResponseRecorder {
		return callImportRequest(s, db, input, query, "")
	}
	firstCall := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/contacts/import"+query, strings.NewReader(input))
		w := httptest.NewRecorder()
		s.importCSV(w, req, db, "")
		if w.Code != 200 {
			t.Fatalf("import status %d: %s", w.Code, w.Body.String())
		}
		return w
	}
	preview := firstCall("?validate_only=true")
	var report importReport
	if err := json.Unmarshal(preview.Body.Bytes(), &report); err != nil || report.Valid != 1 || report.Duplicates != 1 || len(report.Errors) != 1 || report.Imported != 0 {
		t.Fatalf("preview: %+v %v", report, err)
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM contacts WHERE email='import@example.com'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("preview wrote contacts: %d %v", count, err)
	}
	first := firstCall("?progress=true")
	if !strings.Contains(first.Body.String(), `"type":"progress"`) || !strings.Contains(first.Body.String(), `"type":"result"`) {
		t.Fatalf("missing progress: %s", first.Body.String())
	}
	firstCall("")
	if err := db.QueryRow(ctx, `SELECT count(*) FROM contact_events e JOIN contacts c ON c.id=e.contact_id WHERE c.email='import@example.com' AND e.kind='profile.updated'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("retry duplicated events: %d %v", count, err)
	}
	// A later profile edit must survive replay of the original import.
	if _, err := store.Upsert(ctx, db, "import@example.com", map[string]any{"first_name": "Edited"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := call("")
			if w.Code != 200 {
				t.Errorf("replay status: %d", w.Code)
			}
		}()
	}
	wg.Wait()
	var name string
	if err := db.QueryRow(ctx, "SELECT profile->>'first_name' FROM contacts WHERE email='import@example.com'").Scan(&name); err != nil || name != "Edited" {
		t.Fatalf("replay overwrote edit: %q %v", name, err)
	}
	concurrent := csvFixture([][]string{{"concurrent-import@example.com", `{"first_name":"Concurrent"}`}})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := callImportRequest(s, db, concurrent, "", "concurrent-key-0001")
			if w.Code != 200 {
				t.Errorf("concurrent status: %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if err := db.QueryRow(ctx, `SELECT count(*) FROM contact_events e JOIN contacts c ON c.id=e.contact_id WHERE c.email='concurrent-import@example.com' AND e.kind='profile.updated'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("concurrent duplicate events: %d %v", count, err)
	}
	const key = "test-import-key-0001"
	if w := callImportRequest(s, db, input, "", key); w.Code != 200 {
		t.Fatalf("key status: %d", w.Code)
	}
	changed := csvFixture([][]string{{"import@example.com", `{"first_name":"Changed"}`}})
	if w := callImportRequest(s, db, changed, "", key); w.Code != 409 {
		t.Fatalf("expected key conflict: %d", w.Code)
	}
}

func callImportRequest(s Service, db *pgxpool.Pool, input, query, key string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/contacts/import"+query, strings.NewReader(input))
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	s.importCSV(w, req, db, "")
	return w
}
