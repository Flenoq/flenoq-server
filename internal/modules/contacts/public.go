package contacts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"

	"github.com/Flenoq/flenoq-server/internal/platform/publicdomain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newToken() (string, []byte, error) {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		return "", nil, e
	}
	raw := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	return raw, sum[:], nil
}
func tokenHash(raw string) []byte {
	if len(raw) != 43 {
		return nil
	}
	b, e := base64.RawURLEncoding.DecodeString(raw)
	if e != nil || len(b) != 32 {
		return nil
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}

// enqueueLink follows the same test-mode locks as transactional messaging.
func enqueueLink(ctx context.Context, tx pgx.Tx, email, subject, link, key string) error {
	if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(81492034), pg_advisory_xact_lock_shared(81492033)"); e != nil {
		return e
	}
	var mode bool
	if e := tx.QueryRow(ctx, "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&mode); e != nil {
		return e
	}
	status := "queued"
	if mode {
		status = "held"
	}
	body := "<p><a href=\"" + html.EscapeString(link) + "\">Continue</a></p>"
	text := "Continue: " + link
	h := sha256.Sum256([]byte(email + "\x00" + subject + "\x00" + body))
	var id string
	if e := tx.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html,text_body,status)
 VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`, key, h[:], email, subject, body, text, status).Scan(&id); e != nil {
		return e
	}
	if !mode {
		_, e := tx.Exec(ctx, "INSERT INTO delivery_jobs(message_id) VALUES($1)", id)
		return e
	}
	return nil
}
func (s Store) issue(ctx context.Context, tx pgx.Tx, origin, ws, id, email, purpose, list string) error {
	raw, hash, e := newToken()
	if e != nil {
		return e
	}
	var listID any
	if list != "" {
		listID = list
	}
	if _, e = tx.Exec(ctx, `INSERT INTO contact_tokens(token_hash,contact_id,list_id,purpose,expires_at)
 VALUES($1,$2,$3,$4,now()+interval '24 hours')`, hash, id, listID, purpose); e != nil {
		return e
	}
	subject := "Manage email preferences"
	if purpose == "confirm" {
		subject = "Confirm email subscription"
	}
	return enqueueLink(ctx, tx, email, subject, origin+"/preferences#workspace="+ws+"&token="+raw, "contact-link:"+base64.RawURLEncoding.EncodeToString(hash))
}

// RequestLink is intentionally non-enumerating. A bounded workspace and email
// rate limit is enforced in the same transaction before sending any mail.
func (s Store) RequestLink(ctx context.Context, db *pgxpool.Pool, origin, ws, raw, list, purpose string) error {
	email, e := NormalizeEmail(raw)
	if e != nil {
		return ErrInvalid
	}
	if purpose != "confirm" && purpose != "preferences" {
		return ErrInvalid
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if e = lockEmail(ctx, tx, email); e != nil {
		return e
	}
	hashes := s.fingerprints(ws, email)
	for i, bucket := range [][]byte{s.Vault.Fingerprints("contact-rate:"+ws, "workspace")[0], hashes[0]} {
		var attempts int
		if e = tx.QueryRow(ctx, `INSERT INTO contact_rate_limits(bucket,window_start,attempts) VALUES($1,now(),1)
   ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN contact_rate_limits.window_start<now()-interval '1 hour' THEN 1 ELSE contact_rate_limits.attempts+1 END,
   window_start=CASE WHEN contact_rate_limits.window_start<now()-interval '1 hour' THEN now() ELSE contact_rate_limits.window_start END RETURNING attempts`, bucket).Scan(&attempts); e != nil {
			return e
		}
		if attempts > 100 {
			return tx.Commit(ctx)
		}
		if i == 1 && attempts > 3 {
			return tx.Commit(ctx)
		}
	}
	var id string
	if purpose == "confirm" {
		var ok bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM contact_lists WHERE id::text=$1 AND public)", list).Scan(&ok); e != nil {
			return e
		}
		if !ok {
			return tx.Commit(ctx)
		}
		if e = tx.QueryRow(ctx, `INSERT INTO contacts(email) VALUES($1) ON CONFLICT(email) DO UPDATE SET email=EXCLUDED.email RETURNING id`, email).Scan(&id); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `INSERT INTO contact_subscriptions(contact_id,list_id,status) VALUES($1,$2,'pending')
   ON CONFLICT(contact_id,list_id) DO NOTHING`, id, list); e != nil {
			return e
		}
	} else {
		e = tx.QueryRow(ctx, "SELECT id FROM contacts WHERE email=$1", email).Scan(&id)
		if errors.Is(e, pgx.ErrNoRows) {
			return tx.Commit(ctx)
		}
		if e != nil {
			return e
		}
		list = ""
	}
	if e = s.issue(ctx, tx, origin, ws, id, email, purpose, list); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s Store) useToken(ctx context.Context, tx pgx.Tx, raw, purpose string) (id, list, email string, err error) {
	hash := tokenHash(raw)
	if hash == nil {
		return "", "", "", ErrConsent
	}
	err = tx.QueryRow(ctx, `SELECT t.contact_id,coalesce(t.list_id::text,''),c.email FROM contact_tokens t JOIN contacts c ON c.id=t.contact_id
 WHERE t.token_hash=$1 AND t.purpose=$2 AND t.used_at IS NULL AND t.expires_at>now()`, hash, purpose).Scan(&id, &list, &email)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrConsent
	}
	if err != nil {
		return
	}
	if err = lockEmail(ctx, tx, email); err != nil {
		return
	}
	tag, e := tx.Exec(ctx, `UPDATE contact_tokens SET used_at=now() WHERE token_hash=$1 AND used_at IS NULL AND expires_at>now()`, hash)
	if e != nil {
		err = e
		return
	}
	if tag.RowsAffected() != 1 {
		err = ErrConsent
	}
	return
}
func (s Store) Confirm(ctx context.Context, db *pgxpool.Pool, ws, token string) error {
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	id, list, email, e := s.useToken(ctx, tx, token, "confirm")
	if e != nil {
		return e
	}
	var public bool
	if e = tx.QueryRow(ctx, "SELECT public FROM contact_lists WHERE id=$1", list).Scan(&public); e != nil || !public {
		return ErrConsent
	}
	// A verified double opt-in can lift a deletion exclusion, not a complaint.
	hashes := s.fingerprints(ws, email)
	if _, e = tx.Exec(ctx, "DELETE FROM contact_exclusions WHERE email_hash=ANY($1::bytea[]) AND scope='*' AND reason IN ('deleted','unsubscribe')", hashes); e != nil {
		return e
	}
	if e = s.setSubscription(ctx, tx, ws, id, list, "subscribed", "double_opt_in"); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// Preferences consumes a short-lived email capability, then can unsubscribe only.
func (s Store) Preferences(ctx context.Context, db *pgxpool.Pool, ws, token, action, list string) (map[string]any, error) {
	tx, e := db.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(context.Background())
	id, _, email, e := s.useToken(ctx, tx, token, "preferences")
	if e != nil {
		return nil, e
	}
	if action == "subscribe" {
		var public bool
		if e = tx.QueryRow(ctx, "SELECT public FROM contact_lists WHERE id=$1", list).Scan(&public); e != nil || !public {
			return nil, ErrConsent
		}
		if _, e = tx.Exec(ctx, "DELETE FROM contact_exclusions WHERE email_hash=ANY($1::bytea[]) AND scope='*' AND reason='unsubscribe'", s.fingerprints(ws, email)); e != nil {
			return nil, e
		}
		if e = s.setSubscription(ctx, tx, ws, id, list, "subscribed", "preferences"); e != nil {
			return nil, e
		}
	} else if action == "unsubscribe" {
		var member bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM contact_subscriptions WHERE contact_id=$1 AND list_id::text=$2)", id, list).Scan(&member); e != nil || !member {
			return nil, ErrConsent
		}
		if e = s.setSubscription(ctx, tx, ws, id, list, "unsubscribed", "preferences"); e != nil {
			return nil, e
		}
	} else if action == "unsubscribe_all" {
		_, e = tx.Exec(ctx, `INSERT INTO contact_exclusions(email_hash,scope,reason) VALUES($1,'*','unsubscribe')
   ON CONFLICT(email_hash,scope) DO UPDATE SET reason=CASE WHEN contact_exclusions.reason IN ('complaint','hard_bounce') THEN contact_exclusions.reason ELSE 'unsubscribe' END`, s.fingerprints(ws, email)[0])
		if e != nil {
			return nil, e
		}
		if _, e = tx.Exec(ctx, "UPDATE contact_subscriptions SET status='unsubscribed',updated_at=now() WHERE contact_id=$1", id); e != nil {
			return nil, e
		}
		if _, e = tx.Exec(ctx, "INSERT INTO contact_events(contact_id,kind,source) VALUES($1,'unsubscribed','preferences')", id); e != nil {
			return nil, e
		}
	} else if action == "tracking_on" || action == "tracking_off" {
		if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492035)"); e != nil {
			return nil, e
		}
		allowed := action == "tracking_on"
		if _, e = tx.Exec(ctx, `INSERT INTO contact_tracking_consent(contact_id,allowed) VALUES($1,$2)
         ON CONFLICT(contact_id) DO UPDATE SET allowed=excluded.allowed,updated_at=now()`, id, allowed); e != nil {
			return nil, e
		}
		kind := "tracking.denied"
		if allowed {
			kind = "tracking.allowed"
		}
		if _, e = tx.Exec(ctx, "INSERT INTO contact_events(contact_id,kind,source) VALUES($1,$2,'preferences')", id, kind); e != nil {
			return nil, e
		}
	} else if action != "view" {
		return nil, ErrInvalid
	}
	var tracking bool
	if e = tx.QueryRow(ctx, "SELECT coalesce((SELECT allowed FROM contact_tracking_consent WHERE contact_id=$1),false)", id).Scan(&tracking); e != nil {
		return nil, e
	}
	rows, e := tx.Query(ctx, `SELECT l.id,l.name,l.public,coalesce(s.status,'unsubscribed') FROM contact_lists l LEFT JOIN contact_subscriptions s ON s.list_id=l.id AND s.contact_id=$1 WHERE l.public OR s.status IN ('subscribed','pending') ORDER BY l.name`, id)
	if e != nil {
		return nil, e
	}
	items := []map[string]any{}
	for rows.Next() {
		var l, n, st string
		var pub bool
		if e = rows.Scan(&l, &n, &pub, &st); e != nil {
			rows.Close()
			return nil, e
		}
		items = append(items, map[string]any{"id": l, "name": n, "public": pub, "status": st})
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	// Rotate the capability after each request; it never enters a URL query.
	raw, hash, e := newToken()
	if e != nil {
		return nil, e
	}
	_, e = tx.Exec(ctx, `INSERT INTO contact_tokens(token_hash,contact_id,purpose,expires_at) VALUES($1,$2,'preferences',now()+interval '15 minutes')`, hash, id)
	if e != nil {
		return nil, e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, e
	}
	return map[string]any{"lists": items, "token": raw, "tracking_allowed": tracking}, nil
}

// UnsubscribeLink issues a narrowly scoped capability for an RFC 8058 POST.
// The caller must protect the returned URL as a secret.
func (s Store) UnsubscribeLink(ctx context.Context, db *pgxpool.Pool, origin, ws, id, list string) (string, error) {
	tx, e := db.Begin(ctx)
	if e != nil {
		return "", e
	}
	defer tx.Rollback(context.Background())
	var email string
	if e = tx.QueryRow(ctx, `SELECT c.email FROM contacts c JOIN contact_subscriptions s ON s.contact_id=c.id
 WHERE c.id=$1 AND s.list_id=$2 AND s.status='subscribed'`, id, list).Scan(&email); e != nil {
		return "", ErrMissing
	}
	if e = lockEmail(ctx, tx, email); e != nil {
		return "", e
	}
	raw, hash, e := newToken()
	if e != nil {
		return "", e
	}
	_, e = tx.Exec(ctx, `INSERT INTO contact_tokens(token_hash,contact_id,list_id,purpose,expires_at)
 VALUES($1,$2,$3,'unsubscribe',now()+interval '90 days')`, hash, id, list)
	if e != nil {
		return "", e
	}
	var domain string
	e = tx.QueryRow(ctx, "SELECT domain FROM delivery_domain WHERE singleton AND verified_at>now()-interval '30 days'").Scan(&domain)
	if e == nil && publicdomain.Valid(domain) {
		origin = "https://" + domain
	} else if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return "", e
	}
	if e = tx.Commit(ctx); e != nil {
		return "", e
	}
	return origin + "/v1/public/workspaces/" + ws + "/unsubscribe?token=" + raw, nil
}
func (s Store) OneClick(ctx context.Context, db *pgxpool.Pool, ws, token string) error {
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	id, list, _, e := s.useToken(ctx, tx, token, "unsubscribe")
	if e != nil {
		return e
	}
	if e = s.setSubscription(ctx, tx, ws, id, list, "unsubscribed", "one_click"); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
