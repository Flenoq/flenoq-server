package automation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// resetSweep is called while holding the flow row lock. Activation or a new
// version starts a silent baseline; activity during a pause is never backfilled.
func resetSweep(ctx context.Context, tx pgx.Tx, flow string, version int, segment bool) error {
	if _, e := tx.Exec(ctx, "DELETE FROM automation_segment_memberships WHERE flow_id=$1", flow); e != nil {
		return e
	}
	if !segment {
		_, e := tx.Exec(ctx, "DELETE FROM automation_segment_sweeps WHERE flow_id=$1", flow)
		return e
	}
	_, e := tx.Exec(ctx, `INSERT INTO automation_segment_sweeps(flow_id,version) VALUES($1,$2)
 ON CONFLICT(flow_id) DO UPDATE SET version=EXCLUDED.version,cursor_id=NULL,ready_at=NULL,next_at=now()`, flow, version)
	return e
}

// sweep processes at most 100 contacts in one transaction. Flow locks serialize
// it with signal processing and version changes. No run is created in baseline.
func (s *Service) sweep(ctx context.Context, db *pgxpool.Pool) (bool, error) {
	tx, e := db.Begin(ctx)
	if e != nil {
		return false, e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); e != nil {
		return false, e
	}
	var flow string
	var version int
	var cursor *string
	var ready *time.Time
	var raw, ruleRaw []byte
	e = tx.QueryRow(ctx, `SELECT f.id,f.current_version,s.cursor_id::text,s.ready_at,v.definition,v.trigger_rule
 FROM automation_segment_sweeps s JOIN automation_flows f ON f.id=s.flow_id AND f.current_version=s.version
 JOIN automation_versions v ON v.flow_id=f.id AND v.version=f.current_version
 WHERE f.state='active' AND s.next_at<=now() AND v.trigger_rule IS NOT NULL
 ORDER BY s.next_at,f.id FOR UPDATE OF f,s SKIP LOCKED LIMIT 1`).Scan(&flow, &version, &cursor, &ready, &raw, &ruleRaw)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	var d Definition
	var rule segmentrules.Rule
	if json.Unmarshal(raw, &d) != nil || json.Unmarshal(ruleRaw, &rule) != nil || d.Trigger.Kind != "segment" {
		return false, ErrInvalid
	}
	sql, args, e := segmentrules.Compile(rule)
	if e != nil {
		return false, e
	}
	args = append(args, cursor)
	q := fmt.Sprintf("SELECT c.id,coalesce((%s),false) FROM contacts c WHERE ($%d::uuid IS NULL OR c.id>$%d::uuid) ORDER BY c.id LIMIT 100", sql, len(args), len(args))
	rows, e := tx.Query(ctx, q, args...)
	if e != nil {
		return false, e
	}
	type member struct {
		id    string
		match bool
	}
	batch := []member{}
	for rows.Next() {
		var m member
		if e = rows.Scan(&m.id, &m.match); e != nil {
			rows.Close()
			return false, e
		}
		batch = append(batch, m)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return false, e
	}
	for _, m := range batch {
		var previous bool
		inserted := true
		e = tx.QueryRow(ctx, `INSERT INTO automation_segment_memberships(flow_id,contact_id,matched) VALUES($1,$2,$3)
   ON CONFLICT(flow_id,contact_id) DO NOTHING RETURNING false`, flow, m.id, m.match).Scan(&previous)
		if e == pgx.ErrNoRows {
			inserted = false
			e = tx.QueryRow(ctx, "SELECT matched FROM automation_segment_memberships WHERE flow_id=$1 AND contact_id=$2 FOR UPDATE", flow, m.id).Scan(&previous)
			if e == nil {
				_, e = tx.Exec(ctx, "UPDATE automation_segment_memberships SET matched=$3 WHERE flow_id=$1 AND contact_id=$2", flow, m.id, m.match)
			}
		}
		if e != nil {
			return false, e
		}
		if ready == nil || inserted || !m.match || previous {
			continue
		}
		if e = s.sweepRun(ctx, tx, flow, version, m.id, d); e != nil {
			return false, e
		}
	}
	if len(batch) == 100 {
		_, e = tx.Exec(ctx, "UPDATE automation_segment_sweeps SET cursor_id=$2::uuid,next_at=clock_timestamp() WHERE flow_id=$1", flow, batch[len(batch)-1].id)
	} else {
		_, e = tx.Exec(ctx, `UPDATE automation_segment_sweeps SET cursor_id=NULL,
   ready_at=coalesce(ready_at,clock_timestamp()),next_at=clock_timestamp()+interval '5 minutes' WHERE flow_id=$1`, flow)
	}
	if e != nil {
		return false, e
	}
	return true, tx.Commit(ctx)
}

func (s *Service) sweepRun(ctx context.Context, tx pgx.Tx, flow string, version int, contact string, d Definition) error {
	_, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,7739))", flow+":"+contact)
	if e != nil {
		return e
	}
	if d.Trigger.Mode == "once" {
		var seen bool
		e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM automation_runs WHERE flow_id=$1 AND contact_id=$2)", flow, contact).Scan(&seen)
		if e != nil || seen {
			return e
		}
	}
	var signal string
	e = tx.QueryRow(ctx, `INSERT INTO automation_signals(contact_id,kind,name,processed_at)
 VALUES($1,'segment',$2,now()) RETURNING id`, contact, d.Trigger.Name).Scan(&signal)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO automation_runs(flow_id,version,contact_id,signal_id,once_only,node)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, flow, version, contact, signal, d.Trigger.Mode == "once", d.Start)
	return e
}
