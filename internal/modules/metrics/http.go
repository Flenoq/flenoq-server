// Package metrics provides permission-filtered workspace operational summaries.
package metrics

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct{ Access *workspaceaccess.Service }

func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /v1/tenants/{tenant}/workspaces/{workspace}/metrics/overview", s.overview)
}
func (s *Service) overview(w http.ResponseWriter, r *http.Request) {
	tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
	db, release, e := s.Access.Acquire(r, tenant, ws, "messages:read", false)
	if e != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	defer release()
	to := time.Now().UTC()
	from := to.AddDate(0, 0, -30)
	if v := r.URL.Query().Get("to"); v != "" {
		to, e = time.Parse(time.RFC3339, v)
		if e != nil {
			http.Error(w, "invalid period", 400)
			return
		}
	}
	if v := r.URL.Query().Get("from"); v != "" {
		from, e = time.Parse(time.RFC3339, v)
		if e != nil {
			http.Error(w, "invalid period", 400)
			return
		}
	}
	if !from.Before(to) || to.Sub(from) > 366*24*time.Hour {
		http.Error(w, "invalid period", 400)
		return
	}
	permissions := map[string]bool{}
	for _, permission := range []string{"contacts:read", "campaigns:read", "tracking:read"} {
		permissions[permission] = s.Access.Authorize(r, tenant, ws, permission, false) == nil
	}
	out, err := load(r.Context(), db, from, to, permissions)
	if err != nil {
		http.Error(w, "operation failed", 500)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func load(ctx context.Context, db *pgxpool.Pool, from, to time.Time, permissions map[string]bool) (map[string]any, error) {
	var e error
	var total, accepted, failed, held, delivered, bounce, complaint int64
	e = db.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE status='accepted'),
 count(*) FILTER(WHERE status='failed'),count(*) FILTER(WHERE status='held'),
 count(*) FILTER(WHERE delivery_status='delivered'),count(*) FILTER(WHERE delivery_status='hard_bounce'),
 count(*) FILTER(WHERE delivery_status='complaint') FROM messages WHERE created_at >= $1 AND created_at < $2`, from, to).Scan(&total, &accepted, &failed, &held, &delivered, &bounce, &complaint)
	if e != nil {
		return nil, e
	}
	rows, e := db.Query(ctx, `SELECT to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD'),count(*)
 FROM messages WHERE created_at >= $1 AND created_at < $2 GROUP BY 1 ORDER BY 1`, from, to)
	if e != nil {
		return nil, e
	}
	type point struct {
		Day   string `json:"day"`
		Count int64  `json:"count"`
	}
	series := []point{}
	for rows.Next() {
		var p point
		if e = rows.Scan(&p.Day, &p.Count); e != nil {
			rows.Close()
			return nil, e
		}
		series = append(series, p)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	out := map[string]any{"from": from, "to": to, "messages": map[string]int64{"total": total, "accepted": accepted, "failed": failed, "held": held, "delivered": delivered, "hard_bounce": bounce, "complaint": complaint}, "contacts": nil, "campaigns": nil, "tracking": nil}
	out["series"] = series
	if permissions["contacts:read"] {
		var n int64
		if e = db.QueryRow(ctx, "SELECT count(*) FROM contacts WHERE created_at >= $1 AND created_at < $2", from, to).Scan(&n); e != nil {
			return nil, e
		}
		out["contacts"] = n
	}
	if permissions["campaigns:read"] {
		var n int64
		if e = db.QueryRow(ctx, "SELECT count(*) FROM campaigns WHERE created_at >= $1 AND created_at < $2", from, to).Scan(&n); e != nil {
			return nil, e
		}
		out["campaigns"] = n
	}
	if permissions["tracking:read"] {
		var opens, clicks int64
		e = db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE t.kind='open'),count(*) FILTER(WHERE t.kind='click')
   FROM tracking_observations o JOIN tracking_tokens t USING(token_hash) JOIN messages m ON m.id=t.message_id
   WHERE m.created_at >= $1 AND m.created_at < $2`, from, to).Scan(&opens, &clicks)
		if e != nil {
			return nil, e
		}
		out["tracking"] = map[string]int64{"observed_opens": opens, "observed_clicks": clicks}
	}
	return out, nil
}
