package campaigns

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/Flenoq/flenoq-server/internal/platform/marketing"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var placeholders = regexp.MustCompile(`\$([0-9]+)`)

func audienceSQL(d Definition, s Snapshot) (string, []any, error) {
	args := []any{d.ListID}
	where := []string{"EXISTS(SELECT 1 FROM contact_subscriptions s WHERE s.contact_id=c.id AND s.list_id=$1::uuid AND s.status='subscribed')"}
	add := func(rule segmentrules.Rule, neg bool) error {
		sql, a, e := segmentrules.Compile(rule)
		if e != nil {
			return ErrInvalid
		}
		offset := len(args)
		sql = placeholders.ReplaceAllStringFunc(sql, func(x string) string { n, _ := strconv.Atoi(x[1:]); return fmt.Sprintf("$%d", n+offset) })
		args = append(args, a...)
		if neg {
			sql = "NOT COALESCE((" + sql + "),false)"
		}
		where = append(where, "("+sql+")")
		return nil
	}
	if s.Rules != nil {
		if e := add(*s.Rules, false); e != nil {
			return "", nil, e
		}
	}
	for _, r := range s.Exclusions {
		if e := add(r, true); e != nil {
			return "", nil, e
		}
	}
	result := ""
	for i, w := range where {
		if i > 0 {
			result += " AND "
		}
		result += w
	}
	return result, args, nil
}

type messagingRendered struct {
	Version string `json:"version_id"`
	Subject string `json:"subject"`
	HTML    string `json:"html"`
	Text    string `json:"text"`
}

func (s Service) Preview(ctx context.Context, db *pgxpool.Pool, ws string, d Definition, snap Snapshot) (map[string]any, error) {
	if e := validate(&d); e != nil {
		return nil, e
	}
	if e := checkRefs(ctx, db, d); e != nil {
		return nil, e
	}
	where, args, e := audienceSQL(d, snap)
	if e != nil {
		return nil, e
	}
	// Page the audience so preview memory stays bounded for large lists.
	type person struct{ id, email string }
	var matched, eligible int64
	var sampleID string
	cursor := "00000000-0000-0000-0000-000000000000"
	for {
		pageArgs := append(append([]any{}, args...), cursor)
		rows, e := db.Query(ctx, fmt.Sprintf("SELECT c.id,c.email FROM contacts c WHERE (%s) AND c.id>$%d::uuid ORDER BY c.id LIMIT 200", where, len(pageArgs)), pageArgs...)
		if e != nil {
			return nil, e
		}
		batch := []person{}
		for rows.Next() {
			var p person
			if e = rows.Scan(&p.id, &p.email); e != nil {
				rows.Close()
				return nil, e
			}
			batch = append(batch, p)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
		for _, p := range batch {
			ok, e := marketing.Eligible(ctx, db, s.Vault, ws, p.id, p.email, d.ListID)
			if e != nil {
				return nil, e
			}
			if ok {
				eligible++
				if sampleID == "" {
					sampleID = p.id
				}
			}
		}
		matched += int64(len(batch))
		if len(batch) < 200 {
			break
		}
		cursor = batch[len(batch)-1].id
	}
	vars := map[string]string{}
	for k, v := range d.Variables {
		vars[k] = v
	}
	for k := range d.ProfileFields {
		vars[k] = "sample"
	}

	if d.DataSourceID != "" {
		values, _, err := s.loadSource(ctx, db, ws, d.DataSourceID)
		if err != nil {
			return nil, ErrInvalid
		}
		for k, v := range values[sampleID] {
			vars[k] = v
		}
	}
	for k, v := range d.ContactVariables[sampleID] {
		vars[k] = v
	}
	versions := []string{d.TemplateVersionID}
	if d.Experiment != nil {
		versions = append(versions, d.Experiment.TemplateVersionID)
	}
	rendered := []messagingRendered{}
	for _, version := range versions {
		r, e := messaging.RenderVersion(ctx, db, version, vars)
		if e != nil {
			return nil, ErrInvalid
		}
		rendered = append(rendered, messagingRendered{Version: version, Subject: r.Subject, HTML: r.HTML, Text: r.Text})
	}
	return map[string]any{"matched": matched, "eligible": eligible, "previews": rendered}, nil

}
func (s Service) Schedule(ctx context.Context, db *pgxpool.Pool, id string, expected time.Time, snap Snapshot, workspace ...string) error {
	if !validID(id) {
		return ErrMissing
	}
	current, err := s.Get(ctx, db, id)
	if err != nil {
		return err
	}
	var sourceValues map[string]map[string]string
	var sourceRevision int64
	var sealedSource []byte
	if current.Definition.DataSourceID != "" {
		if len(workspace) != 1 || workspace[0] == "" {
			return ErrInvalid
		}
		sourceValues, sourceRevision, err = s.loadSource(ctx, db, workspace[0], current.Definition.DataSourceID)
		if err != nil {
			return ErrInvalid
		}
		raw, err := json.Marshal(sourceValues)
		if err != nil {
			return err
		}
		sealedSource, err = s.Vault.Seal(raw, "campaign-snapshot:"+workspace[0]+":"+id)
		if err != nil {
			return err
		}
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(81492034)"); e != nil {
		return e
	}
	c, e := scan(tx.QueryRow(ctx, "SELECT "+columns+" FROM campaigns WHERE id=$1 FOR UPDATE", id))
	if e != nil {
		return e
	}
	if c.Status != "draft" || !c.UpdatedAt.Equal(expected) {
		return ErrConflict
	}
	if c.Definition.DataSourceID != current.Definition.DataSourceID {
		return ErrConflict
	}
	if c.Definition.DataSourceID != "" {
		var revision int64
		if e = tx.QueryRow(ctx, "SELECT revision FROM campaign_data_sources WHERE id=$1 FOR SHARE", c.Definition.DataSourceID).Scan(&revision); e != nil {
			return ErrConflict
		}
		if revision != sourceRevision {
			return ErrConflict
		}
		if _, e = tx.Exec(ctx, `INSERT INTO campaign_data_snapshots(campaign_id,source_id,source_revision,sealed_values) VALUES($1,$2,$3,$4)`, id, c.Definition.DataSourceID, revision, sealedSource); e != nil {
			return e
		}
	}
	if e = checkRefs(ctx, tx, c.Definition); e != nil {
		return e
	}
	if _, _, e = audienceSQL(c.Definition, snap); e != nil {
		return e
	}
	// Validate rendering before scheduling; recipient-specific variables may override defaults.
	d := c.Definition
	vars := map[string]string{}
	for k, v := range d.Variables {
		vars[k] = v
	}
	for k := range d.ProfileFields {
		vars[k] = "sample"
	}
	applySampleSource(vars, sourceValues)
	for _, v := range d.ContactVariables {
		for k, x := range v {
			vars[k] = x
		}
		break
	}
	if _, e = messaging.RenderVersion(ctx, tx, d.TemplateVersionID, vars); e != nil {
		return ErrInvalid
	}
	if d.Experiment != nil {
		if _, e = messaging.RenderVersion(ctx, tx, d.Experiment.TemplateVersionID, vars); e != nil {
			return ErrInvalid
		}
	}
	var rules any
	if snap.Rules != nil {
		rules, _ = json.Marshal(snap.Rules)
	}
	exclusions, _ := json.Marshal(snap.Exclusions)
	// Use the database clock for immediate scheduling, as Tick compares against SQL now().
	var at time.Time
	if e = tx.QueryRow(ctx, `SELECT now()`).Scan(&at); e != nil {
		return e
	}
	if d.ScheduledAt != nil {
		at = d.ScheduledAt.UTC()
	}
	_, e = tx.Exec(ctx, `UPDATE campaigns SET status='scheduled',scheduled_at=$2,snapshot_rules=$3,snapshot_exclusions=$4,updated_at=now() WHERE id=$1`, id, at, rules, exclusions)
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func readSnapshot(ctx context.Context, tx pgx.Tx, id string) (Snapshot, error) {
	var r, x []byte
	var out Snapshot
	e := tx.QueryRow(ctx, "SELECT snapshot_rules,snapshot_exclusions FROM campaigns WHERE id=$1", id).Scan(&r, &x)
	if e != nil {
		return out, e
	}
	if len(r) > 0 && string(r) != "null" {
		var rule segmentrules.Rule
		if e = json.Unmarshal(r, &rule); e != nil {
			return out, e
		}
		out.Rules = &rule
	}
	e = json.Unmarshal(x, &out.Exclusions)
	return out, e
}
func (s Service) Transition(ctx context.Context, db *pgxpool.Pool, id, action string) error {
	if !validID(id) {
		return ErrMissing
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
	var snap *time.Time
	e = tx.QueryRow(ctx, "SELECT status,snapshot_at FROM campaigns WHERE id=$1 FOR UPDATE", id).Scan(&status, &snap)
	if e == pgx.ErrNoRows {
		return ErrMissing
	}
	if e != nil {
		return e
	}
	next := ""
	switch action {
	case "pause":
		if status != "scheduled" && status != "running" {
			return ErrConflict
		}
		next = "paused"
	case "resume":
		if status != "paused" {
			return ErrConflict
		}
		next = "scheduled"
		if snap != nil {
			next = "running"
		}
	case "cancel":
		if status == "completed" || status == "cancelled" {
			return ErrConflict
		}
		next = "cancelled"
	default:
		return ErrInvalid
	}
	if _, e = tx.Exec(ctx, "UPDATE campaigns SET status=$2,updated_at=now() WHERE id=$1", id, next); e != nil {
		return e
	}
	if next == "cancelled" {
		if _, e = tx.Exec(ctx, "DELETE FROM campaign_data_snapshots WHERE campaign_id=$1", id); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `UPDATE messages SET status='discarded' WHERE campaign_id=$1 AND status IN ('queued','held')`, id); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "DELETE FROM delivery_jobs WHERE message_id IN (SELECT id FROM messages WHERE campaign_id=$1 AND status='discarded')", id); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "UPDATE campaign_recipients SET state='skipped',reason='cancelled' WHERE campaign_id=$1 AND state='pending'", id); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}

// Tick advances at most one campaign and 20 recipients per transaction.
func (s Service) Tick(ctx context.Context, db *pgxpool.Pool, ws string) error {
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(81492033)"); e != nil {
		return e
	}
	c, e := scan(tx.QueryRow(ctx, `SELECT `+columns+` FROM campaigns WHERE (status='scheduled' AND scheduled_at<=now()) OR status='running'
 ORDER BY CASE WHEN status='scheduled' THEN 0 ELSE 1 END,updated_at FOR UPDATE SKIP LOCKED LIMIT 1`))
	if e == ErrMissing {
		return nil
	}
	if e != nil {
		return e
	}
	d := c.Definition
	if c.Status == "scheduled" {
		snap, e := readSnapshot(ctx, tx, c.ID)
		if e != nil {
			return e
		}
		where, args, e := audienceSQL(d, snap)
		if e != nil {
			return e
		}
		args = append(args, c.ID)
		n := len(args)
		variant := "'a'::text"
		if d.Experiment != nil {
			args = append(args, d.Experiment.SamplePercent*100)
			pct := len(args)
			variant = fmt.Sprintf(`CASE WHEN (('x'||substr(md5($%d::text||c.id::text),1,8))::bit(32)::bigint %% 10000)<$%d
    THEN CASE WHEN (('x'||substr(md5('variant'||$%d::text||c.id::text),1,8))::bit(32)::bigint %% 2)=0 THEN 'a' ELSE 'b' END
    ELSE 'pending' END`, n, pct, n)
		}
		fields, _ := json.Marshal(d.ProfileFields)
		args = append(args, fields)
		profileParam := len(args)
		query := fmt.Sprintf(`INSERT INTO campaign_recipients(campaign_id,contact_id,variant,profile_variables,requested_locale)
   SELECT $%d::uuid,c.id,%s,COALESCE((SELECT jsonb_object_agg(f.key,CASE WHEN f.value='email' THEN c.email ELSE c.profile #>> string_to_array(f.value,'.') END)
    FROM jsonb_each_text(COALESCE(NULLIF($%d::jsonb,'null'::jsonb),'{}'::jsonb)) f WHERE (CASE WHEN f.value='email' THEN c.email ELSE c.profile #>> string_to_array(f.value,'.') END) IS NOT NULL),'{}'::jsonb),coalesce(c.profile->>'language','')
   FROM contacts c WHERE %s ON CONFLICT DO NOTHING`, n, variant, profileParam, where)
		if _, e = tx.Exec(ctx, query, args...); e != nil {
			return e
		}
		if d.DataSourceID != "" {
			var sealed []byte
			if e = tx.QueryRow(ctx, "SELECT sealed_values FROM campaign_data_snapshots WHERE campaign_id=$1", c.ID).Scan(&sealed); e != nil {
				return e
			}
			raw, err := s.Vault.Open(sealed, "campaign-snapshot:"+ws+":"+c.ID)
			if err != nil {
				return err
			}
			if _, e = tx.Exec(ctx, `UPDATE campaign_recipients SET profile_variables=profile_variables || COALESCE($2::jsonb -> contact_id::text,'{}'::jsonb) WHERE campaign_id=$1`, c.ID, raw); e != nil {
				return e
			}
			if _, e = tx.Exec(ctx, "DELETE FROM campaign_data_snapshots WHERE campaign_id=$1", c.ID); e != nil {
				return e
			}
		}
		if _, e = tx.Exec(ctx, "UPDATE campaigns SET status='running',snapshot_at=now(),updated_at=now() WHERE id=$1", c.ID); e != nil {
			return e
		}
		return tx.Commit(ctx)
	}
	// Fetch before rendering: pgx cannot run another query on an open result set.
	rows, e := tx.Query(ctx, `SELECT r.contact_id,c.email,r.variant,r.profile_variables,r.requested_locale FROM campaign_recipients r JOIN contacts c ON c.id=r.contact_id
 WHERE r.campaign_id=$1 AND r.state='pending' AND r.variant<>'pending' ORDER BY r.contact_id FOR UPDATE OF r SKIP LOCKED LIMIT 5`, c.ID)
	if e != nil {
		return e
	}
	type recipient struct {
		id, email, variant, locale string
		profile                    map[string]string
	}
	batch := []recipient{}
	for rows.Next() {
		var r recipient
		if e = rows.Scan(&r.id, &r.email, &r.variant, &r.profile, &r.locale); e != nil {
			rows.Close()
			return e
		}
		batch = append(batch, r)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	var testMode bool
	if e = tx.QueryRow(ctx, "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&testMode); e != nil {
		return e
	}
	for _, r := range batch {
		if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,49217))", r.email); e != nil {
			return e
		}
		eligible, e := marketing.Eligible(ctx, tx, s.Vault, ws, r.id, r.email, d.ListID)
		if e != nil {
			return e
		}
		if !eligible {
			if _, e = tx.Exec(ctx, "UPDATE campaign_recipients SET state='skipped',reason='consent_or_suppression' WHERE campaign_id=$1 AND contact_id=$2", c.ID, r.id); e != nil {
				return e
			}
			continue
		}
		version := d.TemplateVersionID
		delay := 0
		if d.Experiment != nil {
			if r.variant == "b" {
				version = d.Experiment.TemplateVersionID
				delay = d.Experiment.DelayBMinutes
			} else {
				delay = d.Experiment.DelayAMinutes
			}
		}
		vars := map[string]string{}
		for k, v := range d.Variables {
			vars[k] = v
		}
		for k, v := range r.profile {
			vars[k] = v
		}
		for k, v := range d.ContactVariables[r.id] {
			vars[k] = v
		}
		locale := strings.ToLower(strings.TrimSpace(r.locale))
		if !messaging.ValidLocale(locale) {
			locale = ""
		}
		rendered, renderErr := messaging.RenderVersionLocale(ctx, tx, version, vars, locale)
		if renderErr != nil {
			if _, e = tx.Exec(ctx, "UPDATE campaign_recipients SET state='invalid',reason='template_render_failed' WHERE campaign_id=$1 AND contact_id=$2", c.ID, r.id); e != nil {
				return e
			}
			continue
		}
		key := "campaign:" + c.ID + ":" + r.id
		hash := sha256.Sum256([]byte(key + "\x00" + rendered.Subject + "\x00" + rendered.HTML))
		status := "queued"
		if testMode {
			status = "held"
		}
		var msg string
		e = tx.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,template_version_id,recipient,subject,html,text_body,status,
   tracking_requested,campaign_id,campaign_contact_id,campaign_list_id,campaign_provider_id,requested_locale,web_version_requested)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
   ON CONFLICT(idempotency_key) DO NOTHING RETURNING id`,
			key, hash[:], version, r.email, rendered.Subject, rendered.HTML, rendered.Text, status, d.Tracking, c.ID, r.id, d.ListID, d.ProviderID, locale, d.WebVersion).Scan(&msg)
		if e == pgx.ErrNoRows {
			// Never adopt an unrelated message with a colliding user idempotency key.
			e = tx.QueryRow(ctx, "SELECT id FROM messages WHERE idempotency_key=$1 AND campaign_id=$2 AND campaign_contact_id=$3 AND request_hash=$4", key, c.ID, r.id, hash[:]).Scan(&msg)
		}
		if e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `UPDATE messages SET campaign_not_before=(SELECT snapshot_at+($2::int * interval '1 minute') FROM campaigns WHERE id=$1) WHERE id=$3`, c.ID, delay, msg); e != nil {
			return e
		}
		if !testMode {
			if _, e = tx.Exec(ctx, `INSERT INTO delivery_jobs(message_id,available_at)
   SELECT $1,greatest(now(),snapshot_at+($3::int * interval '1 minute')) FROM campaigns WHERE id=$2 ON CONFLICT DO NOTHING`, msg, c.ID, delay); e != nil {
				return e
			}
		}
		if _, e = tx.Exec(ctx, "UPDATE campaign_recipients SET state='queued',message_id=$3 WHERE campaign_id=$1 AND contact_id=$2", c.ID, r.id, msg); e != nil {
			return e
		}
	}
	if d.Experiment != nil && c.Winner == "" {
		if _, e = tx.Exec(ctx, `UPDATE campaigns SET experiment_observe_at=now() WHERE id=$1 AND experiment_observe_at IS NULL
		 AND NOT EXISTS(SELECT 1 FROM campaign_recipients WHERE campaign_id=$1 AND variant IN ('a','b') AND state='pending')
		 AND NOT EXISTS(SELECT 1 FROM messages WHERE campaign_id=$1 AND status IN ('queued','processing','held'))`, c.ID); e != nil {
			return e
		}
	}
	if _, e = tx.Exec(ctx, `UPDATE campaigns SET updated_at=now(),status=CASE WHEN
 NOT EXISTS(SELECT 1 FROM campaign_recipients WHERE campaign_id=$1 AND state='pending')
 AND NOT EXISTS(SELECT 1 FROM messages WHERE campaign_id=$1 AND status IN ('queued','processing','held'))
 AND ($2::boolean OR winner IS NOT NULL OR experiment_observe_at+($3::int * interval '1 minute')<=now())
 THEN 'completed' ELSE status END WHERE id=$1`, c.ID, d.Experiment == nil, func() int {
		if d.Experiment != nil {
			return d.Experiment.WindowMinutes
		}
		return 0
	}()); e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	if d.Experiment != nil && c.Winner == "" {
		// Insufficient samples, an open observation window or held messages
		// require an explicit later decision; never invent a winner.
		if err := s.Finalize(ctx, db, c.ID, ""); err != nil && err != ErrConflict {
			return err
		}
	}
	return nil
}
