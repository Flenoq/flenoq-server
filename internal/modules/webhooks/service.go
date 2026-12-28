package webhooks

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	Access *workspaceaccess.Service
	Vault  *secrets.Vault
}
type Endpoint struct {
	ID      string    `json:"id"`
	URL     string    `json:"url"`
	Kinds   []string  `json:"kinds"`
	Enabled bool      `json:"enabled"`
	Created time.Time `json:"created_at"`
}
type Input struct {
	URL     string   `json:"url"`
	Kinds   []string `json:"kinds"`
	Enabled bool     `json:"enabled"`
}

var kinds = map[string]bool{"message.queued": true, "message.held": true, "message.accepted": true, "message.failed": true, "message.unknown": true, "message.discarded": true, "delivery.delivered": true, "delivery.hard_bounce": true, "delivery.soft_bounce": true, "delivery.complaint": true, "automation.step": true}

func valid(in Input) bool {
	if _, e := parseURL(in.URL); e != nil || len(in.Kinds) == 0 || len(in.Kinds) > len(kinds) {
		return false
	}
	seen := map[string]bool{}
	for _, k := range in.Kinds {
		if !kinds[k] || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func secret() ([]byte, string, error) {
	b := make([]byte, 32)
	_, e := rand.Read(b)
	return b, base64.RawURLEncoding.EncodeToString(b), e
}
func aad(ws, id string) string { return "webhook:" + ws + ":" + id }

type handler func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)

func (s *Service) route(permission string, mutate bool, fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		db, release, e := s.Access.Acquire(r, r.PathValue("tenant"), r.PathValue("workspace"), permission, mutate)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, r.PathValue("workspace"))
	}
}
func (s *Service) Register(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}"
	m.HandleFunc("GET "+p+"/webhooks", s.route("webhooks:read", false, s.list))
	m.HandleFunc("POST "+p+"/webhooks", s.route("webhooks:manage", true, s.create))
	m.HandleFunc("PUT "+p+"/webhooks/{webhook}", s.route("webhooks:manage", true, s.update))
	m.HandleFunc("DELETE "+p+"/webhooks/{webhook}", s.route("webhooks:manage", true, s.delete))
	m.HandleFunc("POST "+p+"/webhooks/{webhook}/rotate", s.route("webhooks:manage", true, s.rotate))
	m.HandleFunc("GET "+p+"/webhooks/{webhook}/deliveries", s.route("webhooks:read", false, s.deliveries))
}
func response(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, e error) {
	if errors.Is(e, pgx.ErrNoRows) {
		http.Error(w, "not found", 404)
	} else {
		http.Error(w, "webhook operation failed", 500)
	}
}
func id(r *http.Request) (string, bool) {
	v := r.PathValue("webhook")
	_, e := uuid.Parse(v)
	return v, e == nil
}
func decode(w http.ResponseWriter, r *http.Request) (Input, bool) {
	var in Input
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || !valid(in) {
		http.Error(w, "invalid webhook", 400)
		return in, false
	}
	return in, true
}
func (s *Service) list(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	rows, e := db.Query(r.Context(), "SELECT id,url,kinds,enabled,created_at FROM webhook_endpoints ORDER BY created_at DESC LIMIT 100")
	if e != nil {
		fail(w, e)
		return
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		var v Endpoint
		if e = rows.Scan(&v.ID, &v.URL, &v.Kinds, &v.Enabled, &v.Created); e != nil {
			fail(w, e)
			return
		}
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		fail(w, e)
		return
	}
	response(w, out)
}
func (s *Service) create(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	in, ok := decode(w, r)
	if !ok {
		return
	}
	uid := uuid.NewString()
	raw, shown, e := secret()
	if e != nil {
		fail(w, e)
		return
	}
	// The displayed secret is the signing key, not the underlying random bytes.
	_ = raw
	blob, e := s.Vault.Seal([]byte(shown), aad(ws, uid))
	if e != nil {
		fail(w, e)
		return
	}
	_, e = db.Exec(r.Context(), "INSERT INTO webhook_endpoints(id,url,kinds,secret,enabled) VALUES($1,$2,$3,$4,$5)", uid, in.URL, in.Kinds, blob, in.Enabled)
	if e != nil {
		fail(w, e)
		return
	}
	response(w, map[string]string{"id": uid, "secret": shown})
}
func (s *Service) update(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	uid, ok := id(r)
	if !ok {
		http.Error(w, "invalid id", 400)
		return
	}
	in, ok := decode(w, r)
	if !ok {
		return
	}
	tag, e := db.Exec(r.Context(), "UPDATE webhook_endpoints SET url=$2,kinds=$3,enabled=$4 WHERE id=$1", uid, in.URL, in.Kinds, in.Enabled)
	if e != nil {
		fail(w, e)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, pgx.ErrNoRows)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) delete(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	uid, ok := id(r)
	if !ok {
		http.Error(w, "invalid id", 400)
		return
	}
	tag, e := db.Exec(r.Context(), "DELETE FROM webhook_endpoints WHERE id=$1", uid)
	if e != nil {
		fail(w, e)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, pgx.ErrNoRows)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) rotate(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	uid, ok := id(r)
	if !ok {
		http.Error(w, "invalid id", 400)
		return
	}
	_, shown, e := secret()
	if e != nil {
		fail(w, e)
		return
	}
	blob, e := s.Vault.Seal([]byte(shown), aad(ws, uid))
	if e != nil {
		fail(w, e)
		return
	}
	tag, e := db.Exec(r.Context(), "UPDATE webhook_endpoints SET secret=$2 WHERE id=$1", uid, blob)
	if e != nil {
		fail(w, e)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, pgx.ErrNoRows)
		return
	}
	response(w, map[string]string{"secret": shown})
}
func (s *Service) deliveries(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	uid, ok := id(r)
	if !ok {
		http.Error(w, "invalid id", 400)
		return
	}
	rows, e := db.Query(r.Context(), "SELECT id,kind,resource_id,occurred_at,attempts,status FROM webhook_deliveries WHERE endpoint_id=$1 ORDER BY occurred_at DESC LIMIT 100", uid)
	if e != nil {
		fail(w, e)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, k, resource, status string
		var at time.Time
		var n int
		if e = rows.Scan(&id, &k, &resource, &at, &n, &status); e != nil {
			fail(w, e)
			return
		}
		out = append(out, map[string]any{"id": id, "kind": k, "resource_id": resource, "occurred_at": at, "attempts": n, "status": status})
	}
	if e = rows.Err(); e != nil {
		fail(w, e)
		return
	}
	response(w, out)
}

// ProcessOne leases a delivery before network I/O; receivers deduplicate by event ID.
func (s *Service) ProcessOne(ctx context.Context, db *pgxpool.Pool, ws string) error {
	lease := uuid.NewString()
	var id, endpoint, url, kind, resource string
	var at time.Time
	var encrypted []byte
	var attempts int
	e := db.QueryRow(ctx, `WITH next AS (
 SELECT d.id FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id=d.endpoint_id
 WHERE d.status='pending' AND e.enabled AND d.available_at<=now() AND (d.lease_until IS NULL OR d.lease_until<now())
 ORDER BY d.available_at FOR UPDATE OF d SKIP LOCKED LIMIT 1
 ) UPDATE webhook_deliveries d SET lease_id=$1,lease_until=now()+interval '30 seconds',attempts=attempts+1
 FROM next,webhook_endpoints e WHERE d.id=next.id AND e.id=d.endpoint_id
 RETURNING d.id,d.endpoint_id,e.url,d.kind,d.resource_id,d.occurred_at,e.secret,d.attempts`, lease).Scan(&id, &endpoint, &url, &kind, &resource, &at, &encrypted, &attempts)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	key, e := s.Vault.Open(encrypted, aad(ws, endpoint))
	success := false
	if e == nil {
		body, _ := json.Marshal(map[string]any{"id": id, "type": kind, "resource_id": resource, "occurred_at": at})
		client, closeClient, e := clientFor(ctx, url)
		if e == nil {
			defer closeClient()
			req, e := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(string(body)))
			if e == nil {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Flenoq-Event-ID", id)
				req.Header.Set("X-Flenoq-Signature", signature(key, time.Now().Unix(), body))
				res, e := client.Do(req)
				if e == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
					res.Body.Close()
					success = res.StatusCode >= 200 && res.StatusCode < 300
				}
			}
		}
	}
	status := "pending"
	if success {
		status = "delivered"
	} else if attempts >= 8 {
		status = "failed"
	}
	_, e = db.Exec(ctx, `UPDATE webhook_deliveries SET status=$3,lease_id=NULL,lease_until=NULL,
 available_at=now()+make_interval(secs=>$4) WHERE id=$1 AND lease_id=$2`, id, lease, status, int32(1<<min(attempts, 10)))
	return e
}
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	cursor := "00000000-0000-0000-0000-000000000000"
	for {
		rows, e := s.Access.System.Query(ctx, "SELECT tenant_id,id FROM workspaces WHERE state='active' AND id>$1::uuid ORDER BY id LIMIT 32", cursor)
		type workspace struct{ tenant, id string }
		var list []workspace
		if e == nil {
			for rows.Next() {
				var w workspace
				if rows.Scan(&w.tenant, &w.id) == nil {
					list = append(list, w)
				}
			}
			rows.Close()
		}
		if len(list) == 0 {
			cursor = "00000000-0000-0000-0000-000000000000"
		}
		for _, w := range list {
			if ctx.Err() != nil {
				return
			}
			cursor = w.id
			db, e := s.Access.OpenForWorker(ctx, w.tenant, w.id)
			if e != nil {
				continue
			}
			e = s.ProcessOne(ctx, db, w.id)
			db.Close()
			if e != nil && ctx.Err() == nil {
				slog.Warn("webhook processing failed", "workspace_id", w.id)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// EnqueueAutomation records a deduplicated event in the caller's transaction.
// Only preconfigured, enabled endpoints subscribed to automation.step are eligible.
func EnqueueAutomation(ctx context.Context, tx pgx.Tx, endpointID, executionID, stepID string) error {
	if _, e := uuid.Parse(endpointID); e != nil {
		return errors.New("invalid endpoint")
	}
	if _, e := uuid.Parse(executionID); e != nil {
		return errors.New("invalid execution")
	}
	if _, e := uuid.Parse(stepID); e != nil {
		return errors.New("invalid step")
	}
	tag, e := tx.Exec(ctx, `INSERT INTO webhook_deliveries(endpoint_id,event_key,kind,resource_id)
 SELECT id,'automation:'||$2::text||':'||$3::text,'automation.step',$2::uuid FROM webhook_endpoints
 WHERE id=$1::uuid AND enabled AND 'automation.step'=ANY(kinds)
 ON CONFLICT(endpoint_id,event_key) DO NOTHING`, endpointID, executionID, stepID)
	if e != nil {
		return e
	}
	// A duplicate is successful; distinguish it from an unavailable endpoint.
	if tag.RowsAffected() == 0 {
		var ok bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM webhook_endpoints WHERE id=$1 AND enabled AND 'automation.step'=ANY(kinds))", endpointID).Scan(&ok); e != nil {
			return e
		}
		if !ok {
			return errors.New("webhook unavailable")
		}
	}
	return nil
}
