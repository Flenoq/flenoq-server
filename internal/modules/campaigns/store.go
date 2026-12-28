package campaigns

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/Flenoq/flenoq-server/internal/modules/segmentation"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	Vault         *secrets.Vault
	Access        *workspaceaccess.Service
	sourceFetcher func(context.Context, string, string) (map[string]map[string]string, error)
}

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validID(s string) bool { return uuid.MatchString(s) }
func validate(d *Definition) error {
	d.Name = strings.TrimSpace(d.Name)
	if d.Name == "" || len(d.Name) > 200 || !validID(d.ListID) || !validID(d.TemplateVersionID) || !validID(d.ProviderID) || (d.SegmentID != "" && !validID(d.SegmentID)) || len(d.ExcludeSegmentIDs) > 10 {
		return ErrInvalid
	}
	for _, id := range d.ExcludeSegmentIDs {
		if !validID(id) {
			return ErrInvalid
		}
	}
	if d.Timezone == "" {
		d.Timezone = "UTC"
	}
	if _, e := time.LoadLocation(d.Timezone); e != nil || len(d.Timezone) > 100 {
		return ErrInvalid
	}
	if d.ScheduledAt != nil && d.ScheduledAt.Year() < 1970 {
		return ErrInvalid
	}
	checkVars := func(m map[string]string) bool {
		if len(m) > 100 {
			return false
		}
		for k, v := range m {
			if len(k) > 100 || len(v) > 8192 {
				return false
			}
		}
		return true
	}
	if d.DataSourceID != "" && !validID(d.DataSourceID) {
		return ErrInvalid
	}
	if !checkVars(d.Variables) || len(d.ContactVariables) > 10000 {
		return ErrInvalid
	}
	if len(d.ProfileFields) > 100 {
		return ErrInvalid
	}
	for key, path := range d.ProfileFields {
		if key == "" || len(key) > 100 || !(path == "email" || path == "first_name" || path == "last_name" || path == "language" || path == "timezone" || strings.HasPrefix(path, "custom.") && len(path) > 7 && len(path) <= 100 && regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`).MatchString(path)) {
			return ErrInvalid
		}
	}
	for id, v := range d.ContactVariables {
		if !validID(id) || !checkVars(v) {
			return ErrInvalid
		}
	}
	raw, _ := json.Marshal(d.ContactVariables)
	if len(raw) > 1<<20 {
		return ErrInvalid
	}
	if a := d.Experiment; a != nil {
		if !validID(a.TemplateVersionID) || a.SamplePercent < 1 || a.SamplePercent > 100 || a.WindowMinutes < 1 || a.WindowMinutes > 43200 || a.MinSample < 10 || a.MinSample > 100000 || a.DelayAMinutes < 0 || a.DelayBMinutes < 0 || a.DelayAMinutes > 10080 || a.DelayBMinutes > 10080 {
			return ErrInvalid
		}
		if a.Metric != "delivered" && a.Metric != "opens" && a.Metric != "clicks" {
			return ErrInvalid
		}
		if a.TemplateVersionID == d.TemplateVersionID && a.DelayAMinutes == a.DelayBMinutes {
			return ErrInvalid
		}
	}
	return nil
}

const columns = "id,status,definition,winner,winner_reason,snapshot_at,created_at,updated_at"

type scanner interface{ Scan(...any) error }

func scan(row scanner) (Campaign, error) {
	var c Campaign
	var raw []byte
	var winner, reason *string
	e := row.Scan(&c.ID, &c.Status, &raw, &winner, &reason, &c.SnapshotAt, &c.CreatedAt, &c.UpdatedAt)
	if e == pgx.ErrNoRows {
		return c, ErrMissing
	}
	if e != nil {
		return c, e
	}
	if winner != nil {
		c.Winner = *winner
	}
	if reason != nil {
		c.WinnerReason = *reason
	}
	e = json.Unmarshal(raw, &c.Definition)
	return c, e
}
func (s Service) Get(ctx context.Context, db *pgxpool.Pool, id string) (Campaign, error) {
	if !validID(id) {
		return Campaign{}, ErrMissing
	}
	return scan(db.QueryRow(ctx, "SELECT "+columns+" FROM campaigns WHERE id=$1", id))
}
func (s Service) List(ctx context.Context, db *pgxpool.Pool, cursor string) (map[string]any, error) {
	if cursor == "" {
		cursor = "00000000-0000-0000-0000-000000000000"
	}
	if !validID(cursor) {
		return nil, ErrInvalid
	}
	rows, e := db.Query(ctx, "SELECT "+columns+" FROM campaigns WHERE id>$1 ORDER BY id LIMIT 101", cursor)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	items := []Campaign{}
	for rows.Next() {
		c, e := scan(rows)
		if e != nil {
			return nil, e
		}
		items = append(items, c)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		next = items[99].ID
	}
	return map[string]any{"items": items, "next_cursor": next}, nil
}
func checkRefs(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, d Definition) error {
	var ok bool
	versions := []string{d.TemplateVersionID}
	if d.Experiment != nil {
		versions = append(versions, d.Experiment.TemplateVersionID)
	}
	e := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM template_versions WHERE id=ANY($1::uuid[]))=(SELECT count(DISTINCT x) FROM unnest($1::uuid[]) x)
 AND EXISTS(SELECT 1 FROM smtp_providers WHERE id=$2) AND EXISTS(SELECT 1 FROM contact_lists WHERE id=$3)`, versions, d.ProviderID, d.ListID).Scan(&ok)
	if e != nil {
		return e
	}
	if !ok {
		return ErrInvalid
	}
	if d.DataSourceID != "" {
		if e = db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM campaign_data_sources WHERE id=$1)", d.DataSourceID).Scan(&ok); e != nil {
			return e
		}
		if !ok {
			return ErrInvalid
		}
	}
	return nil
}
func (s Service) Save(ctx context.Context, db *pgxpool.Pool, id string, d Definition) (Campaign, error) {
	if e := validate(&d); e != nil {
		return Campaign{}, e
	}
	if id != "" && !validID(id) {
		return Campaign{}, ErrMissing
	}
	if e := checkRefs(ctx, db, d); e != nil {
		return Campaign{}, e
	}
	raw, _ := json.Marshal(d)
	if id == "" {
		return scan(db.QueryRow(ctx, "INSERT INTO campaigns(name,definition,timezone) VALUES($1,$2,$3) RETURNING "+columns, d.Name, raw, d.Timezone))
	}
	c, e := scan(db.QueryRow(ctx, "UPDATE campaigns SET name=$2,definition=$3,timezone=$4,updated_at=now() WHERE id=$1 AND status='draft' RETURNING "+columns, id, d.Name, raw, d.Timezone))
	if e == ErrMissing {
		return c, ErrConflict
	}
	return c, e
}
func snapshot(ctx context.Context, db *pgxpool.Pool, d Definition) (Snapshot, error) {
	var out Snapshot
	out.Exclusions = []segmentrules.Rule{}
	store := segmentation.Store{}
	if d.SegmentID != "" {
		seg, e := store.Get(ctx, db, d.SegmentID)
		if e != nil {
			return out, ErrInvalid
		}
		r := seg.Rules
		out.Rules = &r
	}
	for _, id := range d.ExcludeSegmentIDs {
		seg, e := store.Get(ctx, db, id)
		if e != nil {
			return out, ErrInvalid
		}
		out.Exclusions = append(out.Exclusions, seg.Rules)
	}
	return out, nil
}
func RulesForAccess(ctx context.Context, db *pgxpool.Pool, d Definition) (Snapshot, error) {
	return snapshot(ctx, db, d)
}
