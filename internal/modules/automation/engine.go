package automation

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/Flenoq/flenoq-server/internal/platform/marketing"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Tick performs bounded work. Database locks and effects share a transaction;
// multiple workers can run concurrently without claiming the same step.
func (s *Service) Tick(ctx context.Context, db *pgxpool.Pool, ws string) error {
	for i := 0; i < 50; i++ {
		worked, e := s.signal(ctx, db)
		if e != nil {
			return e
		}
		if !worked {
			break
		}
	}
	for i := 0; i < 50; i++ {
		worked, e := s.step(ctx, db, ws)
		if e != nil {
			return e
		}
		if !worked {
			break
		}
	}
	// Limit each tick to five pages so one workspace cannot monopolize a worker.
	for i := 0; i < 5; i++ {
		worked, e := s.sweep(ctx, db)
		if e != nil {
			return e
		}
		if !worked {
			break
		}
	}
	return nil
}

type candidate struct {
	id      string
	version int
	raw     []byte
	rule    []byte
}

func (s *Service) signal(ctx context.Context, db *pgxpool.Pool) (bool, error) {
	tx, e := db.Begin(ctx)
	if e != nil {
		return false, e
	}
	defer tx.Rollback(context.Background())
	var id, contact, kind, name string
	var origin *string
	var at time.Time
	e = tx.QueryRow(ctx, `SELECT id,contact_id,kind,name,origin_flow::text,created_at FROM automation_signals
 WHERE processed_at IS NULL ORDER BY created_at,id FOR UPDATE SKIP LOCKED LIMIT 1`).Scan(&id, &contact, &kind, &name, &origin, &at)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	rows, e := tx.Query(ctx, `SELECT f.id,f.current_version,v.definition,v.trigger_rule FROM automation_flows f
 JOIN automation_versions v ON v.flow_id=f.id AND v.version=f.current_version
 WHERE f.state='active' AND f.updated_at<=$1 ORDER BY f.id FOR SHARE OF f`, at)
	if e != nil {
		return false, e
	}
	flows := []candidate{}
	for rows.Next() {
		var c candidate
		if e = rows.Scan(&c.id, &c.version, &c.raw, &c.rule); e != nil {
			rows.Close()
			return false, e
		}
		flows = append(flows, c)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return false, e
	}
	for _, f := range flows {
		if origin != nil && *origin == f.id {
			continue
		}
		var d Definition
		if json.Unmarshal(f.raw, &d) != nil {
			return false, ErrInvalid
		}
		matched := d.Trigger.Kind == kind && d.Trigger.Name == name
		if d.Trigger.Kind == "segment" && kind != "segment" {
			var ready *time.Time
			e = tx.QueryRow(ctx, "SELECT ready_at FROM automation_segment_sweeps WHERE flow_id=$1 AND version=$2", f.id, f.version).Scan(&ready)
			if errors.Is(e, pgx.ErrNoRows) {
				continue
			}
			if e != nil {
				return false, e
			}
			// Ignore events from before the baseline completed, including queued signals.
			if ready == nil || !at.After(*ready) {
				continue
			}

			// Re-evaluate the segment when a contact signal arrives. Only a false -> true
			// transition triggers a run; time-only transitions require a future signal.
			// Only the rule authorized when this version was saved is evaluated.
			// Legacy versions without a snapshot must be resaved before activation.
			if len(f.rule) == 0 {
				continue
			}
			var rule segmentrules.Rule
			if json.Unmarshal(f.rule, &rule) != nil {
				return false, ErrInvalid
			}
			sql, args, err := segmentrules.Compile(rule)
			if err != nil {
				return false, err
			}
			args = append(args, contact)
			var current bool
			e = tx.QueryRow(ctx, fmt.Sprintf("SELECT coalesce((%s),false) FROM contacts c WHERE c.id=$%d::uuid", sql, len(args)), args...).Scan(&current)
			if e != nil {
				return false, e
			}
			var previous bool
			e = tx.QueryRow(ctx, `INSERT INTO automation_segment_memberships(flow_id,contact_id,matched) VALUES($1,$2,$3)
    ON CONFLICT(flow_id,contact_id) DO NOTHING RETURNING false`, f.id, contact, current).Scan(&previous)
			if errors.Is(e, pgx.ErrNoRows) {
				e = tx.QueryRow(ctx, "SELECT matched FROM automation_segment_memberships WHERE flow_id=$1 AND contact_id=$2 FOR UPDATE", f.id, contact).Scan(&previous)
				if e == nil {
					_, e = tx.Exec(ctx, "UPDATE automation_segment_memberships SET matched=$3 WHERE flow_id=$1 AND contact_id=$2", f.id, contact, current)
				}
			}
			if e != nil {
				return false, e
			}
			matched = current && !previous
		}
		if !matched {
			continue
		}
		// Serialize per flow/contact to make once/every reliable across versions.
		_, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 7739))", f.id+":"+contact)
		if e != nil {
			return false, e
		}
		if d.Trigger.Mode == "once" {
			var seen bool
			e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM automation_runs WHERE flow_id=$1 AND contact_id=$2)", f.id, contact).Scan(&seen)
			if e != nil {
				return false, e
			}
			if seen {
				continue
			}
		}
		_, e = tx.Exec(ctx, `INSERT INTO automation_runs(flow_id,version,contact_id,signal_id,once_only,node)
   VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, f.id, f.version, contact, id, d.Trigger.Mode == "once", d.Start)
		if e != nil {
			return false, e
		}
	}
	_, e = tx.Exec(ctx, "UPDATE automation_signals SET processed_at=now() WHERE id=$1", id)
	if e != nil {
		return false, e
	}
	return true, tx.Commit(ctx)
}
func (s *Service) step(ctx context.Context, db *pgxpool.Pool, ws string) (bool, error) {
	tx, e := db.Begin(ctx)
	if e != nil {
		return false, e
	}
	defer tx.Rollback(context.Background())
	var id, flow, contact, node string
	var raw []byte
	var attempts int
	e = tx.QueryRow(ctx, `SELECT r.id,r.flow_id,r.contact_id,r.node,r.attempts,v.definition FROM automation_runs r
 JOIN automation_flows f ON f.id=r.flow_id JOIN automation_versions v ON v.flow_id=r.flow_id AND v.version=r.version
 WHERE f.state='active' AND r.state IN ('ready','waiting') AND r.available_at<=now()
 ORDER BY r.available_at,r.id FOR UPDATE OF r SKIP LOCKED FOR SHARE OF f SKIP LOCKED LIMIT 1`).Scan(&id, &flow, &contact, &node, &attempts, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	var d Definition
	if json.Unmarshal(raw, &d) != nil {
		return false, ErrInvalid
	}
	n, ok := d.Nodes[node]
	if !ok {
		return false, ErrInvalid
	}
	// Savepoint ensures failed effects are rolled back before retry scheduling.
	sub, e := tx.Begin(ctx)
	if e != nil {
		return false, e
	}
	next, state, delay, message, e := s.execute(ctx, sub, ws, id, flow, contact, node, n)
	if e != nil {
		_ = sub.Rollback(ctx)
		state = "ready"
		if attempts+1 >= 5 {
			state = "failed"
		}
		_, e = tx.Exec(ctx, `UPDATE automation_runs SET attempts=attempts+1,state=$2,error='step_failed',
   available_at=now()+($3::int * interval '1 second'),updated_at=now() WHERE id=$1`, id, state, 1<<min(attempts+1, 8))
		if e != nil {
			return false, e
		}
		return true, tx.Commit(ctx)
	}
	var msg any
	if message != "" {
		msg = message
	}
	_, e = sub.Exec(ctx, "INSERT INTO automation_steps(run_id,node,result,message_id) VALUES($1,$2,$3,$4)", id, node, state, msg)
	if e != nil {
		_ = sub.Rollback(ctx)
		return false, e
	}
	if next == "" {
		next = node
	}
	_, e = sub.Exec(ctx, `UPDATE automation_runs SET node=$2,state=$3,attempts=0,error='',
  available_at=now()+($4::int * interval '1 second'),updated_at=now() WHERE id=$1`, id, next, state, delay)
	if e != nil {
		_ = sub.Rollback(ctx)
		return false, e
	}
	if e = sub.Commit(ctx); e != nil {
		return false, e
	}
	return true, tx.Commit(ctx)
}
func (s *Service) execute(ctx context.Context, tx pgx.Tx, ws, run, flow, contact, node string, n Node) (next, state string, delay int, message string, err error) {
	next, state = n.Next, "ready"
	switch n.Type {
	case "stop":
		return "", "completed", 0, "", nil
	case "wait":
		return next, "waiting", n.Seconds, "", nil
	case "condition":
		sql, args, e := segmentrules.Compile(*n.Rule)
		if e != nil {
			return "", "", 0, "", e
		}
		args = append(args, contact)
		var matched bool
		e = tx.QueryRow(ctx, fmt.Sprintf("SELECT coalesce((%s),false) FROM contacts c WHERE c.id=$%d::uuid", sql, len(args)), args...).Scan(&matched)
		if e != nil {
			return "", "", 0, "", e
		}
		if matched {
			next = n.Yes
		} else {
			next = n.No
		}
	case "split":
		h := sha256.Sum256([]byte(run + ":" + node))
		if binary.BigEndian.Uint32(h[:4])%100 < uint32(n.Percent) {
			next = n.Yes
		} else {
			next = n.No
		}
	case "list":
		_, e := tx.Exec(ctx, `INSERT INTO contact_subscriptions(contact_id,list_id,status) VALUES($1,$2,$3)
   ON CONFLICT(contact_id,list_id) DO UPDATE SET status=EXCLUDED.status,updated_at=now()`, contact, n.List, n.Action)
		if e != nil {
			return "", "", 0, "", e
		}
		_, e = tx.Exec(ctx, "INSERT INTO contact_events(contact_id,kind,list_id,source) VALUES($1,$2,$3,$4)", contact, n.Action, n.List, "automation:"+flow)
		if e != nil {
			return "", "", 0, "", e
		}
	case "webhook":
		if s.EnqueueWebhook == nil {
			return "", "", 0, "", ErrInvalid
		}
		if e := s.EnqueueWebhook(ctx, tx, n.Webhook, run, stepUUID(run, node)); e != nil {
			return "", "", 0, "", e
		}
	case "send":
		var email string
		var profile []byte
		if e := tx.QueryRow(ctx, "SELECT email,profile FROM contacts WHERE id=$1", contact).Scan(&email, &profile); e != nil {
			return "", "", 0, "", e
		}
		_, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(81492034),pg_advisory_xact_lock_shared(81492033),pg_advisory_xact_lock(hashtextextended($1,49217))", email)
		if e != nil {
			return "", "", 0, "", e
		}
		if s.Vault == nil {
			return "", "", 0, "", ErrInvalid
		}
		eligible, e := marketing.Eligible(ctx, tx, s.Vault, ws, contact, email, n.List)
		if e != nil {
			return "", "", 0, "", e
		}
		if !eligible {
			return next, state, 0, "", nil
		}
		var p map[string]any
		if json.Unmarshal(profile, &p) != nil {
			return "", "", 0, "", ErrInvalid
		}
		vars := map[string]string{}
		for k, v := range n.Variables {
			switch v {
			case "$email":
				vars[k] = email
			case "$first_name", "$last_name", "$language":
				x, _ := p[v[1:]].(string)
				vars[k] = x
			default:
				vars[k] = v
			}
		}
		locale, _ := p["language"].(string)
		if !messaging.ValidLocale(locale) {
			locale = ""
		}
		rendered, e := messaging.RenderVersionLocale(ctx, tx, n.TemplateVersion, vars, locale)
		if e != nil {
			return "", "", 0, "", e
		}
		if rendered.Subject == "" || rendered.HTML == "" {
			return "", "", 0, "", ErrInvalid
		}
		var test bool
		if e = tx.QueryRow(ctx, "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&test); e != nil {
			return "", "", 0, "", e
		}
		status := "queued"
		if test {
			status = "held"
		}
		key := "automation:" + run + ":" + node
		hash := sha256.Sum256([]byte(key + "\x00" + rendered.Subject + "\x00" + rendered.HTML))
		e = tx.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,template_version_id,recipient,subject,html,text_body,status,
   campaign_contact_id,campaign_list_id,requested_locale) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
			key, hash[:], n.TemplateVersion, email, rendered.Subject, rendered.HTML, rendered.Text, status, contact, n.List, locale).Scan(&message)
		if e != nil {
			return "", "", 0, "", e
		}
		if !test {
			_, e = tx.Exec(ctx, "INSERT INTO delivery_jobs(message_id) VALUES($1)", message)
			if e != nil {
				return "", "", 0, "", e
			}
		}
	default:
		return "", "", 0, "", ErrInvalid
	}
	return next, state, 0, message, nil
}

// stepUUID is a deterministic UUIDv5, stable across retries for one run/node.
func stepUUID(run, node string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(run+":"+node)).String()
}
