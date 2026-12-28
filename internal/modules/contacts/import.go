package contacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const importMaxRows = 1000
const importBatchSize = 100

var importKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)

// Register the complete payload before processing. A key cannot be reused
// with different bytes, including when two requests arrive concurrently.
func registerImport(ctx context.Context, db *pgxpool.Pool, data []byte, key string) ([]byte, bool, error) {
	digest := sha256.Sum256(data)
	if key != "" && !importKeyPattern.MatchString(key) {
		return nil, false, ErrInvalid
	}
	keyMaterial := "payload:" + string(digest[:])
	if key != "" {
		keyMaterial = "client:" + key
	}
	batchKey := sha256.Sum256([]byte(keyMaterial))
	_, err := db.Exec(ctx, `INSERT INTO contact_import_batches(batch_key,payload_digest)
	 VALUES($1,$2) ON CONFLICT DO NOTHING`, batchKey[:], digest[:])
	if err != nil {
		return nil, false, err
	}
	var existing []byte
	err = db.QueryRow(ctx, "SELECT payload_digest FROM contact_import_batches WHERE batch_key=$1", batchKey[:]).Scan(&existing)
	return batchKey[:], bytes.Equal(existing, digest[:]), err
}

type importIssue struct {
	Row   int    `json:"row"`
	Error string `json:"error"`
}
type importRow struct {
	email   string
	profile map[string]any
	line    int
}
type importReport struct {
	Total      int           `json:"total"`
	Valid      int           `json:"valid"`
	Imported   int           `json:"imported"`
	Duplicates int           `json:"duplicates"`
	Errors     []importIssue `json:"errors"`
}

// Parse the entire bounded request before writing anything. CSV syntax errors
// make subsequent physical rows ambiguous and reject the whole request.
func parseContactCSV(body io.Reader) ([]importRow, importReport, error) {
	report := importReport{Errors: []importIssue{}}
	reader := csv.NewReader(body)
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil || len(header) != 2 || header[0] != "email" || header[1] != "profile_json" {
		return nil, report, ErrInvalid
	}
	rows := []importRow{}
	seen := map[string]bool{}
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, report, ErrInvalid
		}
		report.Total++
		if report.Total > importMaxRows {
			return nil, report, ErrInvalid
		}
		line, _ := reader.FieldPos(0)
		if len(record) != 2 {
			report.Errors = append(report.Errors, importIssue{line, "invalid_columns"})
			continue
		}
		email, err := NormalizeEmail(record[0])
		if err != nil {
			report.Errors = append(report.Errors, importIssue{line, "invalid_email"})
			continue
		}
		var profile map[string]any
		if json.Unmarshal([]byte(record[1]), &profile) != nil || profile == nil || !validProfileMap(profile) {
			report.Errors = append(report.Errors, importIssue{line, "invalid_profile"})
			continue
		}
		if seen[email] {
			report.Duplicates++
			continue
		}
		seen[email] = true
		rows = append(rows, importRow{email, profile, line})
	}
	report.Valid = len(rows)
	return rows, report, nil
}

func (s *Service) importCSV(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		result(w, nil, ErrInvalid)
		return
	}
	rows, report, err := parseContactCSV(bytes.NewReader(data))
	if err != nil {
		result(w, nil, ErrInvalid)
		return
	}
	if r.URL.Query().Get("validate_only") == "true" {
		result(w, report, nil)
		return
	}
	batchKey, matches, err := registerImport(r.Context(), db, data, r.Header.Get("Idempotency-Key"))
	if err != nil {
		result(w, nil, err)
		return
	}
	if !matches {
		http.Error(w, "idempotency key conflict", http.StatusConflict)
		return
	}
	streaming := r.URL.Query().Get("progress") == "true"
	var enc *json.Encoder
	if streaming {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		enc = json.NewEncoder(w)
	}
	emit := func(v any) bool {
		if enc == nil {
			return true
		}
		if enc.Encode(v) != nil {
			return false
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		return true
	}
	for start := 0; start < len(rows); start += importBatchSize {
		end := min(start+importBatchSize, len(rows))
		for _, row := range rows[start:end] {
			if r.Context().Err() != nil {
				return
			}
			if _, err := s.Store.upsert(r.Context(), db, row.email, row.profile, true, &importMarker{batchKey: batchKey, row: row.line}); err != nil {
				report.Errors = append(report.Errors, importIssue{row.line, "operation_failed"})
				continue
			}
			report.Imported++
		}
		if !emit(map[string]any{"type": "progress", "processed": end, "total": len(rows)}) {
			return
		}
	}
	if streaming {
		emit(map[string]any{"type": "result", "report": report})
		return
	}
	result(w, report, nil)
}
