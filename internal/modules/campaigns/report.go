package campaigns

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type VariantStats struct {
	Assigned     int64 `json:"assigned"`
	Queued       int64 `json:"queued"`
	Skipped      int64 `json:"skipped"`
	Invalid      int64 `json:"invalid"`
	Accepted     int64 `json:"accepted"`
	Delivered    int64 `json:"delivered"`
	Bounced      int64 `json:"bounced"`
	Complaints   int64 `json:"complaints"`
	Opens        int64 `json:"observed_opens"`
	Clicks       int64 `json:"observed_clicks"`
	Unsubscribed int64 `json:"unsubscribed"`
	Failed       int64 `json:"failed"`
	Unknown      int64 `json:"unknown"`
}

func stats(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, id string, cutoff *time.Time, variant string) (map[string]VariantStats, error) {
	rows, e := db.Query(ctx, `SELECT r.variant,count(*),count(*) FILTER(WHERE r.state='queued'),
 count(*) FILTER(WHERE r.state='skipped'),count(*) FILTER(WHERE r.state='invalid'),
 count(*) FILTER(WHERE m.status='accepted'),
 count(*) FILTER(WHERE EXISTS(SELECT 1 FROM delivery_events e WHERE e.message_id=m.id AND e.kind='delivered' AND ($2::timestamptz IS NULL OR e.occurred_at<=$2))),
 count(*) FILTER(WHERE EXISTS(SELECT 1 FROM delivery_events e WHERE e.message_id=m.id AND e.kind='hard_bounce' AND ($2::timestamptz IS NULL OR e.occurred_at<=$2))),
 count(*) FILTER(WHERE EXISTS(SELECT 1 FROM delivery_events e WHERE e.message_id=m.id AND e.kind='complaint' AND ($2::timestamptz IS NULL OR e.occurred_at<=$2))),
 count(*) FILTER(WHERE EXISTS(SELECT 1 FROM tracking_tokens t JOIN tracking_observations o USING(token_hash) WHERE t.message_id=m.id AND t.kind='open' AND ($2::timestamptz IS NULL OR o.observed_at<=$2))),
 count(*) FILTER(WHERE EXISTS(SELECT 1 FROM tracking_tokens t JOIN tracking_observations o USING(token_hash) WHERE t.message_id=m.id AND t.kind='click' AND ($2::timestamptz IS NULL OR o.observed_at<=$2))),
 count(*) FILTER(WHERE EXISTS(SELECT 1 FROM contact_events e WHERE e.contact_id=r.contact_id AND e.kind='unsubscribed'
 AND (e.list_id IS NULL OR e.list_id=m.campaign_list_id) AND e.created_at>=c.snapshot_at AND ($2::timestamptz IS NULL OR e.created_at<=$2))),
 count(*) FILTER(WHERE m.status='failed'),count(*) FILTER(WHERE m.status='unknown')
 FROM campaign_recipients r JOIN campaigns c ON c.id=r.campaign_id LEFT JOIN messages m ON m.id=r.message_id
 WHERE r.campaign_id=$1 AND ($3::text='' OR r.variant=$3) GROUP BY r.variant`, id, cutoff, variant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]VariantStats{}
	for rows.Next() {
		var v string
		var s VariantStats
		if e = rows.Scan(&v, &s.Assigned, &s.Queued, &s.Skipped, &s.Invalid, &s.Accepted, &s.Delivered, &s.Bounced, &s.Complaints, &s.Opens, &s.Clicks, &s.Unsubscribed, &s.Failed, &s.Unknown); e != nil {
			return nil, e
		}
		out[v] = s
	}
	return out, rows.Err()
}
func (s Service) Report(ctx context.Context, db *pgxpool.Pool, id string, variants ...string) (map[string]any, error) {
	variant := ""
	if len(variants) > 0 {
		variant = variants[0]
	}
	if variant != "" && variant != "a" && variant != "b" && variant != "pending" {
		return nil, ErrInvalid
	}
	c, e := s.Get(ctx, db, id)
	if e != nil {
		return nil, e
	}
	st, e := stats(ctx, db, id, nil, variant)
	if e != nil {
		return nil, e
	}
	return map[string]any{"campaign": c, "variants": st, "unsubscribe_note": "observed after snapshot; not necessarily attributable to campaign"}, nil
}
func metric(s VariantStats, m string) float64 {
	switch m {
	case "delivered":
		return float64(s.Delivered)
	case "opens":
		return float64(s.Opens)
	case "clicks":
		return float64(s.Clicks)
	}
	return 0
}

// significant uses a two-sided pooled two-proportion z test. A manual choice
// is recorded separately and never presented as a statistical conclusion.
func significant(a, b VariantStats, x Experiment) (string, bool) {
	n1, n2 := float64(a.Queued), float64(b.Queued)
	if n1 < float64(x.MinSample) || n2 < float64(x.MinSample) {
		return "", false
	}
	k1, k2 := metric(a, x.Metric), metric(b, x.Metric)
	if k1 < 5 || k2 < 5 || n1-k1 < 5 || n2-k2 < 5 {
		return "", false
	}
	p := (k1 + k2) / (n1 + n2)
	se := math.Sqrt(p * (1 - p) * (1/n1 + 1/n2))
	if se == 0 || math.Abs(k1/n1-k2/n2)/se < 1.96 {
		return "", false
	}
	if k1/n1 > k2/n2 {
		return "a", true
	}
	return "b", true
}
func (s Service) Finalize(ctx context.Context, db *pgxpool.Pool, id, manual string) error {
	if !validID(id) || manual != "" && manual != "a" && manual != "b" {
		return ErrInvalid
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,72891))", id); e != nil {
		return e
	}
	c, e := scan(tx.QueryRow(ctx, "SELECT "+columns+" FROM campaigns WHERE id=$1 FOR UPDATE", id))
	if e != nil {
		return e
	}
	if (c.Status != "running" && c.Status != "completed") || c.Winner != "" || c.Definition.Experiment == nil {
		return ErrConflict
	}
	x := *c.Definition.Experiment
	var cutoff *time.Time
	e = tx.QueryRow(ctx, `SELECT experiment_observe_at+$2::int*interval '1 minute' FROM campaigns WHERE id=$1`, id, x.WindowMinutes).Scan(&cutoff)
	if e != nil {
		return e
	}
	if cutoff == nil || time.Now().Before(*cutoff) {
		return ErrConflict
	}
	var pending bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM campaign_recipients WHERE campaign_id=$1 AND variant IN ('a','b') AND state='pending') OR EXISTS(SELECT 1 FROM messages WHERE campaign_id=$1 AND status IN ('queued','processing','held'))`, id).Scan(&pending); e != nil {
		return e
	}
	if pending {
		return ErrConflict
	}
	st, e := stats(ctx, tx, id, cutoff, "")
	if e != nil {
		return e
	}
	winner, reason := manual, "manual"
	if winner == "" {
		var ok bool
		winner, ok = significant(st["a"], st["b"], x)
		if !ok {
			return ErrConflict
		}
		reason = "two_proportion_z_95"
	}
	if _, e = tx.Exec(ctx, "UPDATE campaigns SET winner=$2,winner_reason=$3,winner_at=now(),updated_at=now() WHERE id=$1", id, winner, reason); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE campaign_recipients SET variant=$2 WHERE campaign_id=$1 AND variant='pending'", id, winner); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s Service) Retry(ctx context.Context, db *pgxpool.Pool, id string) error {
	if !validID(id) {
		return ErrInvalid
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,72891))", id); e != nil {
		return e
	}
	var status string
	if e = tx.QueryRow(ctx, "SELECT status FROM campaigns WHERE id=$1 FOR UPDATE", id).Scan(&status); e == pgx.ErrNoRows {
		return ErrMissing
	} else if e != nil {
		return e
	}
	if status == "cancelled" || status == "draft" || status == "scheduled" {
		return ErrConflict
	}
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(81492033)"); e != nil {
		return e
	}
	var test bool
	if e = tx.QueryRow(ctx, "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&test); e != nil {
		return e
	}
	target := "queued"
	if test {
		target = "held"
	}
	tag, e := tx.Exec(ctx, "UPDATE messages SET status=$2,failure_retryable=false WHERE campaign_id=$1 AND status='failed' AND failure_retryable", id, target)
	if e != nil {
		return e
	}
	if tag.RowsAffected() > 0 {
		if _, e = tx.Exec(ctx, "UPDATE campaigns SET experiment_observe_at=NULL WHERE id=$1 AND winner IS NULL", id); e != nil {
			return e
		}
	}
	if !test {
		if _, e = tx.Exec(ctx, `INSERT INTO delivery_jobs(message_id,available_at)
 SELECT id,greatest(now(),coalesce(campaign_not_before,now())) FROM messages WHERE campaign_id=$1 AND status='queued'
 ON CONFLICT DO NOTHING`, id); e != nil {
			return e
		}
	}
	if status == "completed" {
		if _, e = tx.Exec(ctx, "UPDATE campaigns SET status='running',updated_at=now() WHERE id=$1", id); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}
