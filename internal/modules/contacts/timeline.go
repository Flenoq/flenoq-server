package contacts

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TimelineAccess controls the independently authorized sources in a contact timeline.
type TimelineAccess struct {
	Messages, Lists, Events, Segments, Tracking, Analytics bool
}

type timelineEntry struct {
	Kind      string    `json:"kind"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
	ListID    string    `json:"list_id,omitempty"`
	SegmentID string    `json:"segment_id,omitempty"`
}

// ruleSources prevents a segment snapshot from revealing membership derived from
// data the caller cannot read, including through negative conditions.
func ruleSources(r segmentrules.Rule, a TimelineAccess) bool {
	if r.Field == "list" && !a.Lists {
		return false
	}
	if (r.Field == "event" || r.Field == "rfm_recency" || r.Field == "rfm_frequency" || r.Field == "rfm_monetary" || r.Field == "last_activity") && !a.Events {
		return false
	}
	if r.Field == "email_activity" && (!a.Messages || ((r.Event == "open" || r.Event == "click") && !a.Tracking)) {
		return false
	}
	if (r.Field == "web_pageview" || r.Field == "web_conversion") && !a.Analytics {
		return false
	}
	for _, child := range r.Rules {
		if !ruleSources(child, a) {
			return false
		}
	}
	return true
}

type timelineCursor struct {
	Anchor    time.Time `json:"a"`
	Phase     string    `json:"p"`
	SegmentID string    `json:"s,omitempty"`
	At        time.Time `json:"t,omitempty"`
	RowID     string    `json:"i,omitempty"`
	Category  string    `json:"c,omitempty"`
}

func timelineScope(scope, id string, a TimelineAccess) string {
	// Bind the cursor to both the workspace and the effective source permissions.
	return fmt.Sprintf("contact-timeline:%s:%s:%t:%t:%t:%t:%t:%t", scope, id, a.Messages, a.Lists, a.Events, a.Segments, a.Tracking, a.Analytics)
}
func (s Store) sealTimelineCursor(c timelineCursor, scope string) (string, error) {
	if s.Vault == nil {
		return "", ErrInvalid
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sealed, err := s.Vault.Seal(b, scope)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}
func (s Store) openTimelineCursor(token, scope string) (timelineCursor, error) {
	var c timelineCursor
	if s.Vault == nil || len(token) > 2048 {
		return c, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return c, ErrInvalid
	}
	plain, err := s.Vault.Open(raw, scope)
	if err != nil || json.Unmarshal(plain, &c) != nil {
		return c, ErrInvalid
	}
	if c.Anchor.IsZero() || (c.Phase != "segments" && c.Phase != "history") ||
		(c.SegmentID != "" && !idPattern.MatchString(c.SegmentID)) ||
		(c.RowID != "" && (!idPattern.MatchString(c.RowID) || c.At.IsZero() || c.Category == "")) {
		return c, ErrInvalid
	}
	return c, nil
}

// UnifiedTimeline remains a first-page compatibility helper. A snapshot is a
// current membership evaluation, not a historical membership transition.
func (s Store) UnifiedTimeline(ctx context.Context, db *pgxpool.Pool, id string, access TimelineAccess) ([]timelineEntry, bool, error) {
	entries, next, err := s.TimelinePage(ctx, db, id, access, 200, "", "")
	return entries, next != "", err
}

// TimelinePage bounds both returned entries and segment evaluations. An empty
// page may still carry a cursor if the scanned segments did not match.
func (s Store) TimelinePage(ctx context.Context, db *pgxpool.Pool, id string, a TimelineAccess, limit int, token, scope string) ([]timelineEntry, string, error) {
	if !idPattern.MatchString(id) || limit < 1 || limit > 200 {
		return nil, "", ErrInvalid
	}
	binding := timelineScope(scope, id, a)
	c := timelineCursor{}
	var err error
	if token != "" {
		c, err = s.openTimelineCursor(token, binding)
		if err != nil {
			return nil, "", err
		}
	}
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback(context.Background())
	var now time.Time
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT now(),EXISTS(SELECT 1 FROM contacts WHERE id=$1::uuid)", id).Scan(&now, &exists); err != nil {
		return nil, "", err
	}
	if !exists {
		return nil, "", ErrMissing
	}
	// Do not reveal membership derived from identified web activity when
	// identification is disabled, including negative segment rules.
	if a.Segments && a.Analytics {
		var enabled bool
		if err = tx.QueryRow(ctx, "SELECT enabled AND identify_enabled FROM web_analytics_settings WHERE singleton").Scan(&enabled); err != nil {
			return nil, "", err
		}
		a.Analytics = enabled
	}
	if token == "" {
		c.Anchor = now
		c.Phase = "history"
		if a.Segments {
			c.Phase = "segments"
		}
	}
	if c.Anchor.After(now) || now.Sub(c.Anchor) > 24*time.Hour {
		return nil, "", ErrInvalid
	}
	out := []timelineEntry{}
	finish := func(next bool) ([]timelineEntry, string, error) {
		cursor := ""
		if next {
			var e error
			cursor, e = s.sealTimelineCursor(c, binding)
			if e != nil {
				return nil, "", e
			}
		}
		if e := tx.Commit(ctx); e != nil {
			return nil, "", e
		}
		return out, cursor, nil
	}
	if c.Phase == "segments" && a.Segments {
		start := c.SegmentID
		if start == "" {
			start = "00000000-0000-0000-0000-000000000000"
		}
		// Read at most 201 candidates, to bound work even when no rule matches.
		rows, e := tx.Query(ctx, "SELECT id,name,rules FROM contact_segments WHERE id>$1::uuid ORDER BY id LIMIT 201", start)
		if e != nil {
			return nil, "", e
		}
		type segment struct {
			id, name string
			raw      []byte
		}
		batch := []segment{}
		for rows.Next() {
			var v segment
			if e = rows.Scan(&v.id, &v.name, &v.raw); e != nil {
				rows.Close()
				return nil, "", e
			}
			batch = append(batch, v)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, "", e
		}
		evaluated := 0
		for _, seg := range batch {
			if evaluated == 200 || len(out) == limit {
				break
			}
			evaluated++
			c.SegmentID = seg.id
			var rule segmentrules.Rule
			if json.Unmarshal(seg.raw, &rule) != nil || !ruleSources(rule, a) {
				continue
			}
			expr, args, e := segmentrules.Compile(rule)
			if e != nil {
				continue
			}
			// Relative windows use the first page's anchor, not each request's now().
			if strings.Contains(expr, "now()") {
				expr = strings.ReplaceAll(expr, "now()", fmt.Sprintf("$%d::timestamptz", len(args)+1))
				args = append(args, c.Anchor)
			}
			args = append(args, id)
			var member bool
			query := fmt.Sprintf("SELECT EXISTS(SELECT 1 FROM contacts c WHERE c.id=$%d::uuid AND (%s))", len(args), expr)
			if e = tx.QueryRow(ctx, query, args...).Scan(&member); e != nil {
				return nil, "", e
			}
			if member {
				out = append(out, timelineEntry{Kind: "segment.membership.snapshot", Source: seg.name, SegmentID: seg.id, CreatedAt: c.Anchor})
			}
		}
		if evaluated < len(batch) {
			return finish(true)
		}
		c.Phase = "history"
		c.SegmentID = ""
		if len(out) == limit {
			return finish(true)
		}
	}
	remaining := limit - len(out)
	var at any
	rowID := "00000000-0000-0000-0000-000000000000"
	if !c.At.IsZero() {
		at = c.At
		rowID = c.RowID
	}
	rows, err := tx.Query(ctx, `WITH entries AS (
 SELECT id,'contact'::text AS category,kind,source,created_at AS at,coalesce(list_id::text,'') AS list_id
 FROM contact_events WHERE contact_id=$1::uuid AND ((list_id IS NULL AND kind NOT IN ('subscribed','unsubscribed','pending')) OR $2::boolean)
 AND (kind NOT LIKE 'tracking.%' OR $5::boolean)
 UNION ALL SELECT m.id,'message','message.'||CASE WHEN m.delivery_status<>'unobserved' THEN m.delivery_status ELSE m.status END,'messaging',m.created_at,''
 FROM messages m JOIN contacts c ON lower(m.recipient)=c.email WHERE c.id=$1::uuid AND $3::boolean
 UNION ALL SELECT id,'event','event.'||name,'events',occurred_at,'' FROM contact_business_events WHERE contact_id=$1::uuid AND $4::boolean
 UNION ALL SELECT id,'web','web.'||kind,'web-analytics',occurred_at,'' FROM web_analytics_events
 WHERE contact_id=$1::uuid AND $6::boolean AND EXISTS(SELECT 1 FROM web_analytics_settings WHERE singleton AND enabled AND identify_enabled)
 ) SELECT id,category,kind,source,at,list_id FROM entries
 WHERE at<=$7 AND ($8::timestamptz IS NULL OR (at,id,category)<($8,$9::uuid,$10))
 ORDER BY at DESC,id DESC,category DESC LIMIT $11`, id, a.Lists, a.Messages, a.Events, a.Tracking, a.Analytics, c.Anchor, at, rowID, c.Category, remaining+1)
	if err != nil {
		return nil, "", err
	}
	type historyRow struct {
		id, category string
		e            timelineEntry
	}
	batch := []historyRow{}
	for rows.Next() {
		var v historyRow
		if err = rows.Scan(&v.id, &v.category, &v.e.Kind, &v.e.Source, &v.e.CreatedAt, &v.e.ListID); err != nil {
			rows.Close()
			return nil, "", err
		}
		batch = append(batch, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, "", err
	}
	more := len(batch) > remaining
	if more {
		batch = batch[:remaining]
	}
	for _, v := range batch {
		out = append(out, v.e)
		c.At = v.e.CreatedAt
		c.RowID = v.id
		c.Category = v.category
	}
	return finish(more)
}
