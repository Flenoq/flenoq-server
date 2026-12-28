package segmentation

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrConflict = errors.New("idempotency conflict")

type Goal struct {
	Type     string   `json:"type"`
	Value    *float64 `json:"value,omitempty"`
	Currency string   `json:"currency,omitempty"`
}
type EventInput struct {
	ContactID  string         `json:"contact_id"`
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
	OccurredAt *time.Time     `json:"occurred_at,omitempty"`
	ExternalID string         `json:"external_id,omitempty"`
	Goal       *Goal          `json:"goal,omitempty"`
}
type Event struct {
	ID string `json:"id"`
	EventInput
}
type EventPage struct {
	Items      []Event `json:"items"`
	NextCursor string  `json:"next_cursor"`
}
type SegmentInput struct {
	Name  string `json:"name"`
	Rules Rule   `json:"rules"`
}
type Segment struct {
	ID string `json:"id"`
	SegmentInput
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
type SegmentPage struct {
	Items      []Segment `json:"items"`
	NextCursor string    `json:"next_cursor"`
}
type MemberPage struct {
	Items       []contacts.Contact `json:"items"`
	NextCursor  string             `json:"next_cursor"`
	EvaluatedAt time.Time          `json:"evaluated_at"`
}
type Store struct{}
type scanner interface{ Scan(...any) error }

const eventCols = "id,contact_id,name,properties,occurred_at,coalesce(external_id,''),goal_type,goal_value::float8,coalesce(goal_currency,'')"

func scanEvent(row scanner) (Event, error) {
	var out Event
	var props []byte
	var goalType *string
	var val *float64
	var currency string
	e := row.Scan(&out.ID, &out.ContactID, &out.Name, &props, &out.OccurredAt, &out.ExternalID, &goalType, &val, &currency)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, ErrMissing
	}
	if e != nil {
		return out, e
	}
	if e = json.Unmarshal(props, &out.Properties); e != nil {
		return out, e
	}
	if goalType != nil {
		out.Goal = &Goal{Type: *goalType, Value: val, Currency: currency}
	}
	return out, nil
}
func (s Store) Record(ctx context.Context, db *pgxpool.Pool, in EventInput) (Event, error) {
	if !uuidPattern.MatchString(in.ContactID) || !namePattern.MatchString(in.Name) || len(in.ExternalID) > 200 || strings.ContainsAny(in.ExternalID, "\r\n\x00") {
		return Event{}, ErrInvalid
	}
	if in.Properties == nil {
		in.Properties = map[string]any{}
	}
	props, e := json.Marshal(in.Properties)
	if e != nil || len(props) > 16384 {
		return Event{}, ErrInvalid
	}
	if in.OccurredAt != nil {
		v := in.OccurredAt.UTC()
		in.OccurredAt = &v
		if v.After(time.Now().Add(5*time.Minute)) || v.Year() < 1970 {
			return Event{}, ErrInvalid
		}
	}
	var gt, gc, gv any
	if in.Goal != nil {
		if !validGoal(in.Goal.Type) {
			return Event{}, ErrInvalid
		}
		if in.Goal.Currency != "" && !currencyPattern.MatchString(in.Goal.Currency) {
			return Event{}, ErrInvalid
		}
		if in.Goal.Value != nil {
			n := *in.Goal.Value
			if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 1e12 {
				return Event{}, ErrInvalid
			}
			if in.Goal.Currency == "" {
				return Event{}, ErrInvalid
			}
			gv = n
		}
		gt = in.Goal.Type
		if in.Goal.Currency != "" {
			gc = in.Goal.Currency
		}
	}
	raw, e := json.Marshal(in)
	if e != nil {
		return Event{}, ErrInvalid
	}
	hash := sha256.Sum256(raw)
	var external any
	if in.ExternalID != "" {
		external = in.ExternalID
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return Event{}, e
	}
	defer tx.Rollback(context.Background())
	// Lock the contact against concurrent erasure.
	var exists bool
	e = tx.QueryRow(ctx, "SELECT true FROM contacts WHERE id=$1 FOR KEY SHARE", in.ContactID).Scan(&exists)
	if errors.Is(e, pgx.ErrNoRows) {
		return Event{}, ErrMissing
	}
	if e != nil {
		return Event{}, e
	}
	var id string
	e = tx.QueryRow(ctx, `INSERT INTO contact_business_events(contact_id,name,properties,occurred_at,external_id,request_hash,goal_type,goal_value,goal_currency)
 VALUES($1,$2,$3,coalesce($4::timestamptz,now()),$5,$6,$7,$8,$9)
 ON CONFLICT(external_id) DO NOTHING RETURNING id`, in.ContactID, in.Name, props, in.OccurredAt, external, hash[:], gt, gv, gc).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		var old []byte
		if e = tx.QueryRow(ctx, "SELECT id,request_hash FROM contact_business_events WHERE external_id=$1", external).Scan(&id, &old); e != nil {
			return Event{}, e
		}
		if string(old) != string(hash[:]) {
			return Event{}, ErrConflict
		}
	} else if e != nil {
		return Event{}, e
	}
	out, e := scanEvent(tx.QueryRow(ctx, "SELECT "+eventCols+" FROM contact_business_events WHERE id=$1", id))
	if e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

type eventCursor struct {
	At time.Time `json:"at"`
	ID string    `json:"id"`
}

func encodeCursor(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}
func (s Store) Events(ctx context.Context, db *pgxpool.Pool, contact, cursor string) (EventPage, error) {
	out := EventPage{Items: []Event{}}
	if !uuidPattern.MatchString(contact) {
		return out, ErrInvalid
	}
	var at *time.Time
	var id *string
	if cursor != "" {
		b, e := base64.RawURLEncoding.DecodeString(cursor)
		var c eventCursor
		if e != nil || json.Unmarshal(b, &c) != nil || c.At.IsZero() || !uuidPattern.MatchString(c.ID) {
			return out, ErrInvalid
		}
		at = &c.At
		id = &c.ID
	}
	rows, e := db.Query(ctx, "SELECT "+eventCols+` FROM contact_business_events WHERE contact_id=$1
 AND ($2::timestamptz IS NULL OR (occurred_at,id)<($2,$3::uuid)) ORDER BY occurred_at DESC,id DESC LIMIT 101`, contact, at, id)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		v, e := scanEvent(rows)
		if e != nil {
			return out, e
		}
		out.Items = append(out.Items, v)
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	if len(out.Items) > 100 {
		out.Items = out.Items[:100]
		v := out.Items[99]
		out.NextCursor = encodeCursor(eventCursor{*v.OccurredAt, v.ID})
	}
	return out, nil
}
func scanSegment(row scanner) (Segment, error) {
	var out Segment
	var rules []byte
	e := row.Scan(&out.ID, &out.Name, &rules, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, ErrMissing
	}
	if e == nil {
		e = json.Unmarshal(rules, &out.Rules)
	}
	return out, e
}

const segmentCols = "id,name,rules,created_at,updated_at"

func (s Store) Save(ctx context.Context, db *pgxpool.Pool, id string, in SegmentInput) (Segment, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 || (id != "" && !uuidPattern.MatchString(id)) {
		return Segment{}, ErrInvalid
	}
	if _, _, e := Compile(in.Rules); e != nil {
		return Segment{}, e
	}
	raw, e := json.Marshal(in.Rules)
	if e != nil {
		return Segment{}, ErrInvalid
	}
	if id == "" {
		return scanSegment(db.QueryRow(ctx, "INSERT INTO contact_segments(name,rules) VALUES($1,$2) RETURNING "+segmentCols, in.Name, raw))
	}
	return scanSegment(db.QueryRow(ctx, "UPDATE contact_segments SET name=$2,rules=$3,updated_at=now() WHERE id=$1 RETURNING "+segmentCols, id, in.Name, raw))
}
func (s Store) Get(ctx context.Context, db *pgxpool.Pool, id string) (Segment, error) {
	if !uuidPattern.MatchString(id) {
		return Segment{}, ErrInvalid
	}
	return scanSegment(db.QueryRow(ctx, "SELECT "+segmentCols+" FROM contact_segments WHERE id=$1", id))
}
func (s Store) List(ctx context.Context, db *pgxpool.Pool, cursor string) (SegmentPage, error) {
	out := SegmentPage{Items: []Segment{}}
	if cursor == "" {
		cursor = "00000000-0000-0000-0000-000000000000"
	}
	if !uuidPattern.MatchString(cursor) {
		return out, ErrInvalid
	}
	rows, e := db.Query(ctx, "SELECT "+segmentCols+" FROM contact_segments WHERE id>$1 ORDER BY id LIMIT 101", cursor)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		v, e := scanSegment(rows)
		if e != nil {
			return out, e
		}
		out.Items = append(out.Items, v)
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	if len(out.Items) > 100 {
		out.Items = out.Items[:100]
		out.NextCursor = out.Items[99].ID
	}
	return out, nil
}
func (s Store) Delete(ctx context.Context, db *pgxpool.Pool, id string) error {
	if !uuidPattern.MatchString(id) {
		return ErrInvalid
	}
	tag, e := db.Exec(ctx, "DELETE FROM contact_segments WHERE id=$1", id)
	if e == nil && tag.RowsAffected() == 0 {
		return ErrMissing
	}
	return e
}
func (s Store) Preview(ctx context.Context, db *pgxpool.Pool, rules Rule) (int64, error) {
	where, args, e := Compile(rules)
	if e != nil {
		return 0, e
	}
	var n int64
	e = db.QueryRow(ctx, "SELECT count(*) FROM contacts c WHERE "+where, args...).Scan(&n)
	return n, e
}
func (s Store) Members(ctx context.Context, db *pgxpool.Pool, id, cursor string) (MemberPage, error) {
	return s.members(ctx, db, "", id, cursor, nil)
}
func (s Store) EligibleMembers(ctx context.Context, db *pgxpool.Pool, ws, id, cursor string, vault *secrets.Vault) (MemberPage, error) {
	if vault == nil || ws == "" {
		return MemberPage{}, ErrInvalid
	}
	return s.members(ctx, db, ws, id, cursor, vault)
}
func (s Store) members(ctx context.Context, db *pgxpool.Pool, ws, id, cursor string, vault *secrets.Vault) (MemberPage, error) {
	out := MemberPage{Items: []contacts.Contact{}}
	seg, e := s.Get(ctx, db, id)
	if e != nil {
		return out, e
	}
	return s.MembersForSegment(ctx, db, ws, seg, cursor, vault)
}
func (s Store) MembersForSegment(ctx context.Context, db *pgxpool.Pool, ws string, seg Segment, cursor string, vault *secrets.Vault) (MemberPage, error) {
	out := MemberPage{Items: []contacts.Contact{}}
	where, args, e := Compile(seg.Rules)
	if e != nil {
		return out, e
	}
	if cursor == "" {
		cursor = "00000000-0000-0000-0000-000000000000"
	}
	if !uuidPattern.MatchString(cursor) {
		return out, ErrInvalid
	}
	// Keyset paging evaluates current rules and consent on each request.
	for len(out.Items) <= 100 {
		params := append(append([]any{}, args...), cursor)
		query := "SELECT c.id,c.email,c.profile,c.created_at::text FROM contacts c WHERE (" + where + ") AND c.id>$" + strconv.Itoa(len(params)) + "::uuid"
		if vault != nil {
			query += " AND EXISTS (SELECT 1 FROM contact_subscriptions s WHERE s.contact_id=c.id AND s.status='subscribed')"
		}
		query += " ORDER BY c.id LIMIT 200"
		rows, err := db.Query(ctx, query, params...)
		if err != nil {
			return out, err
		}
		batch := []contacts.Contact{}
		for rows.Next() {
			var c contacts.Contact
			var raw []byte
			if err = rows.Scan(&c.ID, &c.Email, &raw, &c.CreatedAt); err != nil {
				rows.Close()
				return out, err
			}
			if err = json.Unmarshal(raw, &c.Profile); err != nil {
				rows.Close()
				return out, err
			}
			batch = append(batch, c)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return out, err
		}
		for _, c := range batch {
			cursor = c.ID
			if vault != nil {
				hashes := vault.Fingerprints("contact-exclusion:"+ws, c.Email)
				var eligible bool
				err = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM contact_subscriptions s WHERE s.contact_id=$1 AND s.status='subscribed'
    AND NOT EXISTS(SELECT 1 FROM contact_exclusions x WHERE x.email_hash=ANY($2::bytea[]) AND x.scope IN ('*',s.list_id::text)))`, c.ID, hashes).Scan(&eligible)
				if err != nil {
					return out, err
				}
				if !eligible {
					continue
				}
			}
			out.Items = append(out.Items, c)
			if len(out.Items) > 100 {
				break
			}
		}
		if len(batch) < 200 {
			break
		}
	}
	if len(out.Items) > 100 {
		out.Items = out.Items[:100]
		out.NextCursor = out.Items[99].ID
	}

	out.EvaluatedAt = time.Now().UTC()
	return out, nil
}
