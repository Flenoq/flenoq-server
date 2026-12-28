package contacts

import (
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"
	"unicode/utf8"

	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrInvalid = errors.New("invalid input")
var ErrMissing = errors.New("not found")
var ErrConsent = errors.New("consent required")

type Store struct{ Vault *secrets.Vault }
type Profile struct {
	FirstName  string         `json:"first_name,omitempty"`
	LastName   string         `json:"last_name,omitempty"`
	ExternalID string         `json:"external_id,omitempty"`
	Language   string         `json:"language,omitempty"`
	Timezone   string         `json:"timezone,omitempty"`
	Custom     map[string]any `json:"custom,omitempty"`
}
type Contact struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	Profile   Profile `json:"profile"`
	CreatedAt string  `json:"created_at"`
}
type List struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Public bool   `json:"public"`
}

func NormalizeEmail(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	a, e := mail.ParseAddress(s)
	if e != nil || a.Address != s || len(s) > 254 || strings.ContainsAny(s, "\r\n") || !utf8.ValidString(s) {
		return "", ErrInvalid
	}
	return s, nil
}
func validProfile(p Profile) bool {
	b, e := json.Marshal(p)
	if e != nil || len(b) > 16384 {
		return false
	}
	for _, v := range p.Custom {
		switch v.(type) {
		case nil, string, float64, bool:
		default:
			return false
		}
	}
	return true
}
func lockEmail(ctx context.Context, tx pgx.Tx, email string) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 49217))", email)
	return err
}
func scanContact(row pgx.Row) (Contact, error) {
	var c Contact
	var raw []byte
	err := row.Scan(&c.ID, &c.Email, &raw, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrMissing
	}
	if err == nil {
		err = json.Unmarshal(raw, &c.Profile)
	}
	return c, err
}

// Upsert merges supplied profile keys; explicit null removes a key. It never changes subscriptions.
func (s Store) Upsert(ctx context.Context, db *pgxpool.Pool, raw string, patch map[string]any) (Contact, error) {
	return s.upsert(ctx, db, raw, patch, false, nil)
}

type importMarker struct {
	batchKey []byte
	row      int
}

// Imports avoid emitting another profile change when an identical row is retried.
func (s Store) upsert(ctx context.Context, db *pgxpool.Pool, raw string, patch map[string]any, skipUnchanged bool, marker *importMarker) (Contact, error) {
	email, e := NormalizeEmail(raw)
	if e != nil {
		return Contact{}, e
	}
	if patch == nil {
		patch = map[string]any{}
	}
	allowed := map[string]bool{"first_name": true, "last_name": true, "external_id": true, "language": true, "timezone": true, "custom": true}
	for k := range patch {
		if !allowed[k] {
			return Contact{}, ErrInvalid
		}
	}
	b, e := json.Marshal(patch)
	if e != nil || len(b) > 16384 {
		return Contact{}, ErrInvalid
	}
	var p Profile
	if json.Unmarshal(b, &p) != nil || !validProfile(p) {
		return Contact{}, ErrInvalid
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return Contact{}, e
	}
	defer tx.Rollback(context.Background())
	if marker != nil {
		tag, err := tx.Exec(ctx, `INSERT INTO contact_import_rows(batch_key,row_number)
		 VALUES($1,$2) ON CONFLICT DO NOTHING`, marker.batchKey, marker.row)
		if err != nil {
			return Contact{}, err
		}
		if tag.RowsAffected() == 0 {
			return Contact{}, tx.Commit(ctx)
		}
	}
	if e = lockEmail(ctx, tx, email); e != nil {
		return Contact{}, e
	}
	c, e := scanContact(tx.QueryRow(ctx, `INSERT INTO contacts(email,profile) VALUES($1,jsonb_strip_nulls($2::jsonb))
 ON CONFLICT(email) DO UPDATE SET profile=jsonb_strip_nulls(contacts.profile || $2::jsonb),updated_at=now()
 WHERE NOT $3::boolean OR contacts.profile IS DISTINCT FROM jsonb_strip_nulls(contacts.profile || $2::jsonb)
 RETURNING id,email,profile,created_at::text`, email, b, skipUnchanged))
	if skipUnchanged && errors.Is(e, ErrMissing) {
		c, e = scanContact(tx.QueryRow(ctx, "SELECT id,email,profile,created_at::text FROM contacts WHERE email=$1", email))
		if e != nil {
			return c, e
		}
		return c, tx.Commit(ctx)
	}
	if e != nil {
		return c, e
	}
	_, e = tx.Exec(ctx, "INSERT INTO contact_events(contact_id,kind,source) VALUES($1,'profile.updated','api')", c.ID)
	if e != nil {
		return c, e
	}
	return c, tx.Commit(ctx)
}
func (s Store) Get(ctx context.Context, db *pgxpool.Pool, id string) (Contact, error) {
	return scanContact(db.QueryRow(ctx, "SELECT id,email,profile,created_at::text FROM contacts WHERE id=$1::uuid", id))
}
func (s Store) ListContacts(ctx context.Context, db *pgxpool.Pool, after, search string) ([]Contact, string, error) {
	if len(search) > 254 || (after != "" && !idPattern.MatchString(after)) {
		return nil, "", ErrInvalid
	}
	if after == "" {
		after = "00000000-0000-0000-0000-000000000000"
	}
	rows, e := db.Query(ctx, `SELECT id,email,profile,created_at::text FROM contacts WHERE id>$1::uuid
 AND ($2='' OR position(lower($2) in email)>0) ORDER BY id LIMIT 101`, after, search)
	if e != nil {
		return nil, "", e
	}
	defer rows.Close()
	items := []Contact{}
	for rows.Next() {
		c, e := scanContact(rows)
		if e != nil {
			return nil, "", e
		}
		items = append(items, c)
	}
	if e = rows.Err(); e != nil {
		return nil, "", e
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		next = items[99].ID
	}
	return items, next, nil
}
func (s Store) SaveList(ctx context.Context, db *pgxpool.Pool, id, name string, public bool) (List, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 200 {
		return List{}, ErrInvalid
	}
	var l List
	var e error
	if id == "" {
		e = db.QueryRow(ctx, "INSERT INTO contact_lists(name,public) VALUES($1,$2) RETURNING id,name,public", name, public).Scan(&l.ID, &l.Name, &l.Public)
	} else {
		e = db.QueryRow(ctx, "UPDATE contact_lists SET name=$2,public=$3 WHERE id=$1::uuid RETURNING id,name,public", id, name, public).Scan(&l.ID, &l.Name, &l.Public)
	}
	if errors.Is(e, pgx.ErrNoRows) {
		e = ErrMissing
	}
	return l, e
}
func (s Store) Lists(ctx context.Context, db *pgxpool.Pool) ([]List, error) {
	rows, e := db.Query(ctx, "SELECT id,name,public FROM contact_lists ORDER BY name,id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []List{}
	for rows.Next() {
		var l List
		if e = rows.Scan(&l.ID, &l.Name, &l.Public); e != nil {
			return nil, e
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
func (s Store) DeleteList(ctx context.Context, db *pgxpool.Pool, id string) error {
	t, e := db.Exec(ctx, "DELETE FROM contact_lists WHERE id=$1::uuid", id)
	if e == nil && t.RowsAffected() == 0 {
		return ErrMissing
	}
	return e
}
func (s Store) fingerprints(ws, email string) [][]byte {
	return s.Vault.Fingerprints("contact-exclusion:"+ws, email)
}

// SetSubscription records explicit consent or opt-out under the same email lock.
// A source is required; confirmation is handled separately for public signups.
func (s Store) SetSubscription(ctx context.Context, db *pgxpool.Pool, ws, id, list, status, source string) error {
	if (status != "subscribed" && status != "unsubscribed") || strings.TrimSpace(source) == "" || len(source) > 200 {
		return ErrInvalid
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if e = s.setSubscription(ctx, tx, ws, id, list, status, source); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s Store) setSubscription(ctx context.Context, tx pgx.Tx, ws, id, list, status, source string) error {
	var email string
	if e := tx.QueryRow(ctx, "SELECT email FROM contacts WHERE id=$1::uuid", id).Scan(&email); errors.Is(e, pgx.ErrNoRows) {
		return ErrMissing
	} else if e != nil {
		return e
	}
	if e := lockEmail(ctx, tx, email); e != nil {
		return e
	}
	// Recheck after acquiring the lock (contact may have been deleted).
	if e := tx.QueryRow(ctx, "SELECT email FROM contacts WHERE id=$1::uuid", id).Scan(&email); errors.Is(e, pgx.ErrNoRows) {
		return ErrMissing
	} else if e != nil {
		return e
	}
	var exists bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM contact_lists WHERE id=$1::uuid)", list).Scan(&exists); e != nil {
		return e
	}
	if !exists {
		return ErrMissing
	}
	hashes := s.fingerprints(ws, email)
	if status == "subscribed" {
		// A fresh explicit consent may lift list opt-out, never global exclusion.
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM contact_exclusions WHERE email_hash=ANY($1::bytea[]) AND scope='*')", hashes).Scan(&exists); e != nil {
			return e
		}
		if exists {
			return ErrConsent
		}
		if _, e := tx.Exec(ctx, "DELETE FROM contact_exclusions WHERE email_hash=ANY($1::bytea[]) AND scope=$2", hashes, list); e != nil {
			return e
		}
	} else {
		if _, e := tx.Exec(ctx, `INSERT INTO contact_exclusions(email_hash,scope,reason) VALUES($1,$2,'unsubscribe')
   ON CONFLICT(email_hash,scope) DO UPDATE SET reason=EXCLUDED.reason`, hashes[0], list); e != nil {
			return e
		}
	}
	if _, e := tx.Exec(ctx, `INSERT INTO contact_subscriptions(contact_id,list_id,status) VALUES($1,$2,$3)
 ON CONFLICT(contact_id,list_id) DO UPDATE SET status=EXCLUDED.status,updated_at=now()`, id, list, status); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "INSERT INTO contact_events(contact_id,kind,list_id,source) VALUES($1,$2,$3,$4)", id, status, list, source)
	return e
}
func (s Store) Delete(ctx context.Context, db *pgxpool.Pool, ws, id string) error {
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	var email string
	e = tx.QueryRow(ctx, "SELECT email FROM contacts WHERE id=$1::uuid", id).Scan(&email)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrMissing
	}
	if e != nil {
		return e
	}
	// Take the delivery gate before email locks, matching worker lock order.
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492033)"); e != nil {
		return e
	}
	if e = lockEmail(ctx, tx, email); e != nil {
		return e
	}
	match := `(lower(recipient)=$1 OR lower(substring(recipient from '<([^<>]+)>'))=$1 OR $1=ANY(cc) OR $1=ANY(bcc) OR reply_to=$1)`
	if _, e = tx.Exec(ctx, "DELETE FROM delivery_jobs WHERE message_id IN (SELECT id FROM messages WHERE "+match+")", email); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `UPDATE messages SET recipient='erased@invalid',subject='[erased]',html='',text_body='',cc='{}',bcc='{}',reply_to='',attachments='[]',
 idempotency_key='erased:'||id::text,request_hash=decode(repeat('00',32),'hex'),
 status=CASE WHEN status IN ('queued','held') THEN 'discarded' WHEN status='processing' THEN 'unknown' ELSE status END
 WHERE `+match, email); e != nil {
		return e
	}
	// Preserve a global exclusion so imports cannot restore the deleted contact's consent.
	_, e = tx.Exec(ctx, `INSERT INTO contact_exclusions(email_hash,scope,reason) VALUES($1,'*','deleted')
 ON CONFLICT(email_hash,scope) DO NOTHING`, s.fingerprints(ws, email)[0])
	if e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, "DELETE FROM contacts WHERE id=$1::uuid", id)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return ErrMissing
	}
	return tx.Commit(ctx)
}
func (s Store) Subscriptions(ctx context.Context, db *pgxpool.Pool, id string) ([]map[string]string, error) {
	rows, e := db.Query(ctx, "SELECT list_id,status FROM contact_subscriptions WHERE contact_id=$1::uuid ORDER BY list_id", id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var l, st string
		if e = rows.Scan(&l, &st); e != nil {
			return nil, e
		}
		out = append(out, map[string]string{"list_id": l, "status": st})
	}
	return out, rows.Err()
}
func (s Store) Timeline(ctx context.Context, db *pgxpool.Pool, id string, includeMessages ...bool) ([]map[string]string, error) {
	messages := len(includeMessages) > 0 && includeMessages[0]
	rows, e := db.Query(ctx, `SELECT kind,coalesce(list_id::text,''),source,created_at::text FROM (
  SELECT kind,list_id,source,created_at FROM contact_events WHERE contact_id=$1::uuid
  UNION ALL
  SELECT 'message.'||m.status,NULL::uuid,'messaging',m.created_at FROM messages m
   JOIN contacts c ON lower(m.recipient)=c.email WHERE c.id=$1::uuid AND $2::boolean
 ) timeline ORDER BY timeline.created_at DESC LIMIT 200`, id, messages)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var k, l, src, at string
		if e = rows.Scan(&k, &l, &src, &at); e != nil {
			return nil, e
		}
		out = append(out, map[string]string{"kind": k, "list_id": l, "source": src, "created_at": at})
	}
	return out, rows.Err()
}
