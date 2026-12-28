package messaging

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errNativeEvent = errors.New("invalid native event")

func nativeSourceType(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string) (string, error) {
	if !validProviderID(id) {
		return "", errNativeEvent
	}
	var raw []byte
	if err := db.QueryRow(ctx, "SELECT config FROM smtp_providers WHERE id=$1 FOR UPDATE", id).Scan(&raw); err != nil {
		return "", err
	}
	var c SMTPConfig
	if json.Unmarshal(raw, &c) != nil || c.providerType() == "smtp" || c.providerType() == "ses" || !c.validProvider() {
		return "", errNativeEvent
	}
	return c.providerType(), nil
}
func validVerificationKey(kind, key string) bool {
	if len(key) < 32 || len(key) > 8192 || strings.ContainsAny(key, "\r\n") {
		return false
	}
	if kind == "sendgrid" {
		der, err := base64.StdEncoding.DecodeString(key)
		if err != nil {
			return false
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return false
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		return ok && ec.Curve.Params().BitSize >= 256
	}
	return kind == "mailgun" || kind == "postmark" || kind == "sparkpost" || kind == "mailjet"
}
func (s *Service) readNativeSource(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	id := r.PathValue("provider")
	if !validProviderID(id) {
		http.NotFound(w, r)
		return
	}
	var exists bool
	err := db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM native_delivery_sources WHERE provider_id=$1)", id).Scan(&exists)
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, map[string]bool{"configured": exists})
}
func (s *Service) setNativeSource(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	id := r.PathValue("provider")
	tx, err := db.Begin(r.Context())
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	kind, err := nativeSourceType(r.Context(), tx, id)
	if err != nil {
		http.Error(w, "invalid provider", 400)
		return
	}
	var in struct {
		Key string `json:"verification_key"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !validVerificationKey(kind, in.Key) {
		http.Error(w, "invalid verification key", 400)
		return
	}
	sealed, err := s.Vault.Seal([]byte(in.Key), "native-events:"+ws+":"+id)
	if err != nil {
		failed(w)
		return
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO native_delivery_sources(provider_id,verification_key) VALUES($1,$2)
 ON CONFLICT(provider_id) DO UPDATE SET verification_key=excluded.verification_key,updated_at=now()`, id, sealed)
	if err != nil {
		failed(w)
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		failed(w)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) deleteNativeSource(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	id := r.PathValue("provider")
	if !validProviderID(id) {
		http.NotFound(w, r)
		return
	}
	if _, err := db.Exec(r.Context(), "DELETE FROM native_delivery_sources WHERE provider_id=$1", id); err != nil {
		failed(w)
		return
	}
	w.WriteHeader(204)
}
func freshTimestamp(s string, maxAge time.Duration, now time.Time) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return false
	}
	t := time.Unix(n, 0)
	return !t.After(now.Add(5*time.Minute)) && !t.Before(now.Add(-maxAge))
}
func verifyNative(kind, key string, r *http.Request, raw []byte, now time.Time) (token []byte, ok bool) {
	switch kind {
	case "sendgrid":
		ts := r.Header.Get("X-Twilio-Email-Event-Webhook-Timestamp")
		sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Twilio-Email-Event-Webhook-Signature"))
		if err != nil || !freshTimestamp(ts, 24*time.Hour, now) {
			return nil, false
		}
		der, err := base64.StdEncoding.DecodeString(key)
		if err != nil {
			return nil, false
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, false
		}
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, false
		}
		digest := sha256.Sum256(append([]byte(ts), raw...))
		return nil, ecdsa.VerifyASN1(ec, digest[:], sig)
	case "mailgun":
		var p struct {
			Signature struct {
				Timestamp string `json:"timestamp"`
				Token     string `json:"token"`
				Signature string `json:"signature"`
			} `json:"signature"`
		}
		if json.Unmarshal(raw, &p) != nil || len(p.Signature.Token) < 16 || len(p.Signature.Token) > 128 || !freshTimestamp(p.Signature.Timestamp, 24*time.Hour, now) {
			return nil, false
		}
		sig, err := hex.DecodeString(p.Signature.Signature)
		if err != nil {
			return nil, false
		}
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(p.Signature.Timestamp + p.Signature.Token))
		if !hmac.Equal(mac.Sum(nil), sig) {
			return nil, false
		}
		hash := sha256.Sum256([]byte(p.Signature.Token))
		return hash[:], true
	case "postmark", "sparkpost", "mailjet":
		user, pass, ok := r.BasicAuth()
		if !ok {
			return nil, false
		}
		a := sha256.Sum256([]byte(user))
		b := sha256.Sum256([]byte("flenoq"))
		c := sha256.Sum256([]byte(pass))
		d := sha256.Sum256([]byte(key))
		return nil, subtle.ConstantTimeCompare(a[:], b[:])&subtle.ConstantTimeCompare(c[:], d[:]) == 1
	}
	return nil, false
}

type nativeEvent struct {
	ID, Email, Kind, Source string
	At                      time.Time
	Hash                    []byte
}

func addNativeEvent(out *[]nativeEvent, raw json.RawMessage, id, email, kind, source string, at time.Time) {
	if kind == "" || !validProviderID(id) || len(source) > 256 {
		return
	}
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email {
		return
	}
	hash := sha256.Sum256(raw)
	if source == "" {
		source = hex.EncodeToString(hash[:])
	}
	if at.IsZero() || at.Unix() <= 0 {
		return
	}
	*out = append(*out, nativeEvent{id, strings.ToLower(a.Address), kind, source, at, hash[:]})
}
func parseNativeEvents(kind string, raw []byte) ([]nativeEvent, error) {
	raw = bytes.TrimSpace(raw)
	var out []nativeEvent
	switch kind {
	case "sendgrid":
		var rows []json.RawMessage
		if json.Unmarshal(raw, &rows) != nil || len(rows) > 500 {
			return nil, errNativeEvent
		}
		for _, row := range rows {
			var v struct {
				Event, Email string
				Timestamp    int64
				EventID      string `json:"sg_event_id"`
				ID           string `json:"flenoq_message_id"`
				Type         string
			}
			if json.Unmarshal(row, &v) != nil {
				return nil, errNativeEvent
			}
			k := ""
			switch v.Event {
			case "delivered":
				k = "delivered"
			case "spamreport":
				k = "complaint"
			case "bounce":
				if v.Type == "blocked" {
					k = "transient_bounce"
				} else {
					k = "hard_bounce"
				}
			case "dropped":
				k = "rejected"
			case "deferred":
				k = "transient_bounce"
			}
			addNativeEvent(&out, row, v.ID, v.Email, k, v.EventID, time.Unix(v.Timestamp, 0))
		}
	case "mailgun":
		var v struct {
			Data struct {
				Event, Recipient, Severity, ID string
				Timestamp                      float64
				Variables                      map[string]string `json:"user-variables"`
			} `json:"event-data"`
		}
		if json.Unmarshal(raw, &v) != nil {
			return nil, errNativeEvent
		}
		d := v.Data
		k := ""
		switch d.Event {
		case "delivered":
			k = "delivered"
		case "complained":
			k = "complaint"
		case "failed":
			if d.Severity == "permanent" {
				k = "hard_bounce"
			} else if d.Severity == "temporary" {
				k = "transient_bounce"
			}
		}
		addNativeEvent(&out, raw, d.Variables["flenoq_message_id"], d.Recipient, k, d.ID, time.Unix(int64(d.Timestamp), 0))
	case "postmark":
		var v struct {
			RecordType, Type, Email, Recipient, MessageID, DeliveredAt, BouncedAt, ReceivedAt string
			ID                                                                                int64
			Metadata                                                                          map[string]string
		}
		if json.Unmarshal(raw, &v) != nil {
			return nil, errNativeEvent
		}
		k := ""
		switch v.RecordType {
		case "Delivery":
			k = "delivered"
		case "SpamComplaint":
			k = "complaint"
		case "Bounce":
			switch v.Type {
			case "HardBounce":
				k = "hard_bounce"
			case "SpamComplaint":
				k = "complaint"
			default:
				k = "transient_bounce"
			}
		}
		email := v.Recipient
		if email == "" {
			email = v.Email
		}
		date := v.DeliveredAt
		if date == "" {
			date = v.BouncedAt
		}
		if date == "" {
			date = v.ReceivedAt
		}
		at, _ := time.Parse(time.RFC3339Nano, date)
		source := v.MessageID + ":" + v.RecordType + ":" + strconv.FormatInt(v.ID, 10)
		addNativeEvent(&out, raw, v.Metadata["flenoq_message_id"], email, k, source, at)
	case "mailjet":
		var rows []json.RawMessage
		if len(raw) > 0 && raw[0] == '[' {
			if json.Unmarshal(raw, &rows) != nil || len(rows) > 500 {
				return nil, errNativeEvent
			}
		} else {
			if !json.Valid(raw) {
				return nil, errNativeEvent
			}
			rows = []json.RawMessage{raw}
		}
		for _, row := range rows {
			var v struct {
				Event, Email string
				Time         int64
				CustomID     string      `json:"CustomID"`
				MessageID    json.Number `json:"MessageID"`
				HardBounce   bool        `json:"hard_bounce"`
			}
			if json.Unmarshal(row, &v) != nil {
				return nil, errNativeEvent
			}
			k := ""
			switch v.Event {
			case "sent":
				k = "delivered"
			case "spam":
				k = "complaint"
			case "bounce":
				if v.HardBounce {
					k = "hard_bounce"
				} else {
					k = "transient_bounce"
				}
			case "blocked":
				k = "rejected"
			}
			addNativeEvent(&out, row, v.CustomID, v.Email, k, v.MessageID.String()+":"+v.Event+":"+strconv.FormatInt(v.Time, 10), time.Unix(v.Time, 0))
		}
	case "sparkpost":
		var rows []json.RawMessage
		if json.Unmarshal(raw, &rows) != nil || len(rows) > 500 {
			return nil, errNativeEvent
		}
		for _, row := range rows {
			var v struct {
				Msys struct {
					Message struct {
						Type        string
						To          string `json:"rcpt_to"`
						EventID     string `json:"event_id"`
						Timestamp   int64
						BounceClass string            `json:"bounce_class"`
						Meta        map[string]string `json:"rcpt_meta"`
					} `json:"message_event"`
				} `json:"msys"`
			}
			if json.Unmarshal(row, &v) != nil {
				return nil, errNativeEvent
			}
			d := v.Msys.Message
			k := ""
			switch d.Type {
			case "delivery":
				k = "delivered"
			case "spam_complaint":
				k = "complaint"
			case "bounce", "out_of_band":
				if d.BounceClass == "1" {
					k = "hard_bounce"
				} else {
					k = "transient_bounce"
				}
			case "policy_rejection", "generation_rejection":
				k = "rejected"
			}
			addNativeEvent(&out, row, d.Meta["flenoq_message_id"], d.To, k, d.EventID, time.Unix(d.Timestamp, 0))
		}
	default:
		return nil, errNativeEvent
	}
	return out, nil
}

func (s *Service) nativeWebhook(w http.ResponseWriter, r *http.Request) {
	tenant, ws, id := r.PathValue("tenant"), r.PathValue("workspace"), r.PathValue("provider")
	if !validProviderID(tenant) || !validProviderID(ws) || !validProviderID(id) {
		http.NotFound(w, r)
		return
	}
	db, release, err := s.Access.AcquireVerified(r.Context(), tenant, ws)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer release()
	var rawConfig, sealed []byte
	err = db.QueryRow(r.Context(), `SELECT p.config,s.verification_key FROM native_delivery_sources s JOIN smtp_providers p ON p.id=s.provider_id WHERE p.id=$1`, id).Scan(&rawConfig, &sealed)
	if err != nil {
		http.Error(w, "unconfigured provider", 403)
		return
	}
	var c SMTPConfig
	if json.Unmarshal(rawConfig, &c) != nil || !c.validProvider() {
		http.Error(w, "invalid provider", 403)
		return
	}
	key, err := s.Vault.Open(sealed, "native-events:"+ws+":"+id)
	if err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "invalid notification", 400)
		return
	}
	token, ok := verifyNative(c.providerType(), string(key), r, raw, time.Now())
	if !ok {
		http.Error(w, "invalid signature", 403)
		return
	}
	events, err := parseNativeEvents(c.providerType(), raw)
	if err != nil {
		http.Error(w, "invalid notification", 400)
		return
	}
	digest := sha256.Sum256(raw)
	if err = s.applyNativeEvents(r.Context(), db, ws, id, events, token, digest[:]); err != nil {
		if errors.Is(err, errNativeEvent) {
			http.Error(w, "invalid notification", 403)
		} else {
			http.Error(w, "unavailable", 503)
		}
		return
	}
	w.WriteHeader(200)
}

// applyNativeEvents correlates each event with both the selected provider and
// an original envelope recipient before changing status or suppression.
// Only primary-recipient events update the message-level delivery status.
// All events and Mailgun replay receipts commit atomically.
func (s *Service) applyNativeEvents(ctx context.Context, db *pgxpool.Pool, ws, provider string, events []nativeEvent, token, payloadHash []byte) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if len(token) > 0 {
		tag, err := tx.Exec(ctx, `INSERT INTO native_delivery_receipts(provider_id,token_hash,payload_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, provider, token, payloadHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var old []byte
			if err = tx.QueryRow(ctx, "SELECT payload_hash FROM native_delivery_receipts WHERE provider_id=$1 AND token_hash=$2", provider, token).Scan(&old); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare(old, payloadHash) != 1 {
				return errNativeEvent
			}
			return tx.Commit(ctx)
		}
	}
	emails := make([]string, 0, len(events))
	seen := map[string]bool{}
	for _, ev := range events {
		if !seen[ev.Email] {
			seen[ev.Email] = true
			emails = append(emails, ev.Email)
		}
	}
	sort.Strings(emails)
	for _, email := range emails {
		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,49217))", email); err != nil {
			return err
		}
	}
	for _, ev := range events {
		var primary bool
		err = tx.QueryRow(ctx, `SELECT lower(recipient)=$3 FROM messages WHERE id=$1 AND provider_id=$2
          AND (lower(recipient)=$3 OR $3=ANY(cc) OR $3=ANY(bcc))`, ev.ID, provider, ev.Email).Scan(&primary)
		// Providers may send events for other applications sharing the account.
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		source := "native:" + provider + ":" + ev.Source
		tag, err := tx.Exec(ctx, `INSERT INTO delivery_events(message_id,source_id,payload_hash,kind,occurred_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(source_id) DO NOTHING`, ev.ID, source, ev.Hash, ev.Kind, ev.At)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var old []byte
			if err = tx.QueryRow(ctx, "SELECT payload_hash FROM delivery_events WHERE source_id=$1", source).Scan(&old); err != nil {
				return err
			}
			if subtle.ConstantTimeCompare(old, ev.Hash) != 1 {
				return errNativeEvent
			}
			continue
		}
		if primary {
			_, err = tx.Exec(ctx, `UPDATE messages SET delivery_status=CASE
   WHEN delivery_status='complaint' OR $2='complaint' THEN 'complaint'
   WHEN delivery_status='hard_bounce' OR $2='hard_bounce' THEN 'hard_bounce'
   WHEN delivery_status='delivered' OR $2='delivered' THEN 'delivered'
   WHEN delivery_status='rejected' OR $2='rejected' THEN 'rejected'
   ELSE $2 END WHERE id=$1`, ev.ID, ev.Kind)
			if err != nil {
				return err
			}
		}
		if ev.Kind == "hard_bounce" || ev.Kind == "complaint" {
			hashes := s.Vault.Fingerprints("contact-exclusion:"+ws, ev.Email)
			_, err = tx.Exec(ctx, `INSERT INTO contact_exclusions(email_hash,scope,reason) VALUES($1,'*',$2)
    ON CONFLICT(email_hash,scope) DO UPDATE SET reason=CASE WHEN contact_exclusions.reason='complaint' THEN 'complaint' ELSE excluded.reason END`, hashes[0], ev.Kind)
			if err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}
