package messaging

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (s *Service) registerDelivery(m *http.ServeMux, p string) {
	s.registerSenders(m, p)
	s.registerWebVersions(m, p)
	m.HandleFunc("GET "+p+"/delivery/settings", s.route("tracking:read", false, s.trackingSettings))
	m.HandleFunc("PUT "+p+"/delivery/settings", s.route("tracking:manage", true, s.setTrackingSettings))
	m.HandleFunc("PUT "+p+"/contacts/{contact}/tracking-consent", s.route("tracking:manage", true, s.setTrackingConsent))
	m.HandleFunc("GET "+p+"/providers/{provider}/ses-events", s.route("providers:read", false, s.readSESSource))
	m.HandleFunc("PUT "+p+"/providers/{provider}/ses-events", s.route("providers:manage", true, s.setSESSource))
	m.HandleFunc("DELETE "+p+"/providers/{provider}/ses-events", s.route("providers:manage", true, s.deleteSESSource))
	m.HandleFunc("GET "+p+"/delivery/metrics", s.route("tracking:read", false, s.deliveryMetrics))
	m.HandleFunc("GET "+p+"/delivery/messages/{message}", s.route("tracking:read", false, s.messageDelivery))
	m.HandleFunc("GET "+p+"/delivery/domain", s.route("tracking:read", false, s.getDomain))
	m.HandleFunc("PUT "+p+"/delivery/domain", s.route("tracking:manage", true, s.setDomain))
	m.HandleFunc("POST "+p+"/delivery/domain/verify", s.route("tracking:manage", true, s.verifyDomain))
	m.HandleFunc("DELETE "+p+"/delivery/domain", s.route("tracking:manage", true, s.deleteDomain))
	m.HandleFunc("GET /.well-known/flenoq-tracking/{workspace}/{token}", s.domainChallenge)
	m.HandleFunc("GET /track/{workspace}/{token}", s.track)
	m.HandleFunc("POST /delivery/ses/{tenant}/{workspace}/{provider}", s.sesWebhook)
	m.HandleFunc("GET "+p+"/providers/{provider}/native-events", s.route("providers:read", false, s.readNativeSource))
	m.HandleFunc("PUT "+p+"/providers/{provider}/native-events", s.route("providers:manage", true, s.setNativeSource))
	m.HandleFunc("DELETE "+p+"/providers/{provider}/native-events", s.route("providers:manage", true, s.deleteNativeSource))
	m.HandleFunc("POST /delivery/native/{tenant}/{workspace}/{provider}", s.nativeWebhook)
}

type TrackingSettings struct {
	Opens  bool     `json:"track_opens"`
	Clicks bool     `json:"track_clicks"`
	Hosts  []string `json:"allowed_hosts"`
}

var ErrDeliveryInput = errors.New("invalid delivery input")

func ReadTrackingSettings(ctx context.Context, db *pgxpool.Pool) (TrackingSettings, error) {
	var b TrackingSettings
	e := db.QueryRow(ctx, "SELECT track_opens,track_clicks,allowed_hosts FROM delivery_settings WHERE singleton").Scan(&b.Opens, &b.Clicks, &b.Hosts)
	return b, e
}
func SaveTrackingSettings(ctx context.Context, db *pgxpool.Pool, b TrackingSettings) error {
	if len(b.Hosts) > 50 {
		return ErrDeliveryInput
	}
	for i, h := range b.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if !validDomain(h) {
			return ErrDeliveryInput
		}
		b.Hosts[i] = h
	}
	if b.Hosts == nil {
		b.Hosts = []string{}
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492035)"); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE delivery_settings SET track_opens=$1,track_clicks=$2,allowed_hosts=$3 WHERE singleton", b.Opens, b.Clicks, b.Hosts); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Service) setTrackingSettings(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b TrackingSettings
	if !decode(w, r, &b) {
		return
	}
	if e := SaveTrackingSettings(r.Context(), db, b); e != nil {
		deliveryError(w, e)
		return
	}
	response(w, 200, b)
}
func deliveryError(w http.ResponseWriter, e error) {
	if errors.Is(e, ErrDeliveryInput) {
		http.Error(w, "invalid request", 400)
	} else {
		failed(w)
	}
}
func (s *Service) setTrackingConsent(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if s.Access.Authorize(r, r.PathValue("tenant"), ws, "contacts:write", true) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	var b struct {
		Allowed *bool  `json:"allowed"`
		Source  string `json:"source"`
	}
	if !decode(w, r, &b) {
		return
	}
	if b.Allowed == nil {
		http.Error(w, "invalid request", 400)
		return
	}
	if e := s.SaveTrackingConsent(r.Context(), db, r.PathValue("contact"), *b.Allowed, b.Source); e != nil {
		deliveryError(w, e)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) SaveTrackingConsent(ctx context.Context, db *pgxpool.Pool, id string, allowed bool, source string) error {
	if strings.TrimSpace(source) == "" || len(source) > 200 || !validProviderID(id) {
		return ErrDeliveryInput
	}
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492035)"); e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, `INSERT INTO contact_tracking_consent(contact_id,allowed)
 SELECT id,$2 FROM contacts WHERE id=$1 ON CONFLICT(contact_id) DO UPDATE SET allowed=excluded.allowed,updated_at=now()`, id, allowed)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return ErrDeliveryInput
	}
	kind := "tracking.denied"
	if allowed {
		kind = "tracking.allowed"
	}
	if _, e = tx.Exec(ctx, "INSERT INTO contact_events(contact_id,kind,source) VALUES($1,$2,$3)", id, kind, source); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Service) setSESSource(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b struct {
		Topic string `json:"topic_arn"`
	}
	if !decode(w, r, &b) {
		return
	}
	if e := SaveSESSource(r.Context(), db, r.PathValue("provider"), b.Topic); e != nil {
		deliveryError(w, e)
		return
	}
	w.WriteHeader(204)
}
func SaveSESSource(ctx context.Context, db *pgxpool.Pool, id, topic string) error {
	m := topicPattern.FindStringSubmatch(topic)
	if !validProviderID(id) || len(m) != 3 {
		return ErrDeliveryInput
	}
	tag, e := db.Exec(ctx, `INSERT INTO delivery_sources(provider_id,topic_arn,account_id)
 SELECT id,$2,$3 FROM smtp_providers WHERE id=$1
 ON CONFLICT(provider_id) DO UPDATE SET topic_arn=excluded.topic_arn,account_id=excluded.account_id`, id, topic, m[2])
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return ErrDeliveryInput
	}
	return nil
}
func (s *Service) deleteSESSource(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if !validProviderID(r.PathValue("provider")) {
		http.NotFound(w, r)
		return
	}
	tag, e := db.Exec(r.Context(), "DELETE FROM delivery_sources WHERE provider_id=$1", r.PathValue("provider"))
	if e != nil {
		failed(w)
		return
	}
	if tag.RowsAffected() == 0 {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(204)
}

type sesEvent struct {
	EventType        string `json:"eventType"`
	NotificationType string `json:"notificationType"`
	Mail             struct {
		Account string `json:"sendingAccountId"`
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
		HeadersTruncated json.RawMessage `json:"headersTruncated"`
		Destination      []string        `json:"destination"`
	} `json:"mail"`
	Delivery struct {
		Timestamp  time.Time `json:"timestamp"`
		Recipients []string  `json:"recipients"`
	} `json:"delivery"`
	Bounce struct {
		Timestamp  time.Time `json:"timestamp"`
		Type       string    `json:"bounceType"`
		Recipients []struct {
			Email string `json:"emailAddress"`
		} `json:"bouncedRecipients"`
	} `json:"bounce"`
	Complaint struct {
		Timestamp  time.Time `json:"timestamp"`
		Recipients []struct {
			Email string `json:"emailAddress"`
		} `json:"complainedRecipients"`
	} `json:"complaint"`
	DeliveryDelay struct {
		Timestamp  time.Time `json:"timestamp"`
		Recipients []struct {
			Email string `json:"emailAddress"`
		} `json:"delayedRecipients"`
	} `json:"deliveryDelay"`
	Reject struct {
		Reason string `json:"reason"`
	} `json:"reject"`
}

func parseSESEvent(n snsEnvelope) (id, kind, email string, at time.Time, account string, err error) {
	var b sesEvent
	if json.Unmarshal([]byte(n.Message), &b) != nil || (string(b.Mail.HeadersTruncated) == "true" || string(b.Mail.HeadersTruncated) == `"true"`) {
		err = errSNS
		return
	}
	for _, h := range b.Mail.Headers {
		if strings.EqualFold(h.Name, "X-Flenoq-Message-ID") {
			if id != "" {
				err = errSNS
				return
			}
			id = h.Value
		}
	}
	if !validProviderID(id) {
		err = errSNS
		return
	}
	typ := b.EventType
	if typ == "" {
		typ = b.NotificationType
	}
	switch typ {
	case "Delivery":
		if len(b.Delivery.Recipients) != 1 {
			err = errSNS
			return
		}
		kind = "delivered"
		email = b.Delivery.Recipients[0]
		at = b.Delivery.Timestamp
	case "Bounce":
		if len(b.Bounce.Recipients) != 1 {
			err = errSNS
			return
		}
		email = b.Bounce.Recipients[0].Email
		at = b.Bounce.Timestamp
		kind = "transient_bounce"
		if b.Bounce.Type == "Permanent" {
			kind = "hard_bounce"
		}
	case "Complaint":
		if len(b.Complaint.Recipients) != 1 {
			err = errSNS
			return
		}
		kind = "complaint"
		email = b.Complaint.Recipients[0].Email
		at = b.Complaint.Timestamp
	case "Reject":
		if len(b.Mail.Destination) != 1 {
			err = errSNS
			return
		}
		kind = "rejected"
		email = b.Mail.Destination[0]
		at, err = time.Parse(time.RFC3339, n.Timestamp)
		if err != nil {
			err = errSNS
			return
		}
	case "DeliveryDelay":
		if len(b.DeliveryDelay.Recipients) != 1 {
			err = errSNS
			return
		}
		kind = "delayed"
		email = b.DeliveryDelay.Recipients[0].Email
		at = b.DeliveryDelay.Timestamp
	default:
		err = errSNS
		return
	}
	email, err = contacts.NormalizeEmail(email)
	if err != nil || at.IsZero() || at.After(time.Now().Add(5*time.Minute)) || b.Mail.Account == "" {
		err = errSNS
		return
	}
	account = b.Mail.Account
	return
}
func (s *Service) sesWebhook(w http.ResponseWriter, r *http.Request) {
	tenant, ws, provider := r.PathValue("tenant"), r.PathValue("workspace"), r.PathValue("provider")
	if !validProviderID(tenant) || !validProviderID(ws) || !validProviderID(provider) {
		http.NotFound(w, r)
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if e != nil {
		http.Error(w, "invalid notification", 400)
		return
	}
	n, e := parseSNS(raw)
	if e != nil {
		http.Error(w, "invalid notification", 400)
		return
	}
	cert, e := fetchSNSCert(r.Context(), n)
	if e != nil {
		http.Error(w, "verification unavailable", 503)
		return
	}
	if verifySNS(n, cert) != nil {
		http.Error(w, "invalid signature", 403)
		return
	}
	rememberCert(n, cert)
	db, release, e := s.Access.AcquireVerified(r.Context(), tenant, ws)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	defer release()
	if n.Type == "SubscriptionConfirmation" {
		var configured bool
		e = db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM delivery_sources WHERE provider_id=$1 AND topic_arn=$2)", provider, n.TopicArn).Scan(&configured)
		if e != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		if !configured {
			http.Error(w, "unconfigured topic", 403)
			return
		}
		if confirmSNS(r.Context(), n) != nil {
			http.Error(w, "confirmation failed", 503)
			return
		}
		w.WriteHeader(204)
		return
	}
	id, kind, email, at, account, e := parseSESEvent(n)
	if e != nil {
		http.Error(w, "unsupported notification", 400)
		return
	}
	hash := sha256.Sum256([]byte(n.Message))
	if e = s.applySESEvent(r.Context(), db, ws, provider, n.TopicArn, account, n.MessageId, id, kind, email, at, hash[:]); e != nil {
		if errors.Is(e, errSNS) {
			http.Error(w, "invalid notification", 403)
		} else {
			http.Error(w, "unavailable", 503)
		}
		return
	}
	w.WriteHeader(204)
}
func (s *Service) applySESEvent(ctx context.Context, db *pgxpool.Pool, ws, provider, topic, account, source, id, kind, email string, at time.Time, hash []byte) error {
	tx, e := db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(context.Background())
	var ok bool
	e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM delivery_sources s JOIN messages m ON m.provider_id=s.provider_id
 WHERE s.provider_id=$1 AND s.topic_arn=$2 AND s.account_id=$3 AND m.id=$4 AND lower(m.recipient)=$5)`, provider, topic, account, id, email).Scan(&ok)
	if e != nil {
		return e
	}
	if !ok {
		return errSNS
	}
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,49217))", email); e != nil {
		return e
	}
	var inserted string
	e = tx.QueryRow(ctx, `INSERT INTO delivery_events(message_id,source_id,payload_hash,kind,occurred_at) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(source_id) DO NOTHING RETURNING id`, id, topic+":"+source, hash, kind, at).Scan(&inserted)
	if errors.Is(e, pgx.ErrNoRows) {
		var old []byte
		if e = tx.QueryRow(ctx, "SELECT payload_hash FROM delivery_events WHERE source_id=$1", topic+":"+source).Scan(&old); e != nil {
			return e
		}
		if string(old) != string(hash) {
			return errSNS
		}
		return tx.Commit(ctx)
	}
	if e != nil {
		return e
	}
	// Complaints and permanent bounces outrank delivery regardless of arrival order.
	_, e = tx.Exec(ctx, `UPDATE messages SET delivery_status=CASE
 WHEN delivery_status='complaint' OR $2='complaint' THEN 'complaint'
 WHEN delivery_status='hard_bounce' OR $2='hard_bounce' THEN 'hard_bounce'
 WHEN delivery_status='delivered' OR $2='delivered' THEN 'delivered'
 WHEN delivery_status='rejected' OR $2='rejected' THEN 'rejected'
 ELSE $2 END WHERE id=$1`, id, kind)
	if e != nil {
		return e
	}
	if kind == "hard_bounce" || kind == "complaint" {
		hashes := s.Vault.Fingerprints("contact-exclusion:"+ws, email)
		_, e = tx.Exec(ctx, `INSERT INTO contact_exclusions(email_hash,scope,reason) VALUES($1,'*',$2)
  ON CONFLICT(email_hash,scope) DO UPDATE SET reason=CASE WHEN contact_exclusions.reason='complaint' THEN 'complaint' ELSE excluded.reason END`, hashes[0], kind)
		if e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}
func ReadDeliveryMetrics(ctx context.Context, db *pgxpool.Pool) (map[string]int64, error) {
	var delivered, bounce, complaint, opens, clicks int64
	e := db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM messages WHERE delivery_status='delivered'),
 (SELECT count(*) FROM delivery_events WHERE kind='hard_bounce'),
 (SELECT count(*) FROM delivery_events WHERE kind='complaint'),
 (SELECT count(*) FROM tracking_observations o JOIN tracking_tokens t USING(token_hash) WHERE t.kind='open'),
 (SELECT count(*) FROM tracking_observations o JOIN tracking_tokens t USING(token_hash) WHERE t.kind='click')`).Scan(&delivered, &bounce, &complaint, &opens, &clicks)
	if e != nil {
		return nil, e
	}
	return map[string]int64{"delivered": delivered, "hard_bounces": bounce, "complaints": complaint, "observed_opens": opens, "observed_clicks": clicks}, nil
}
func (s *Service) deliveryMetrics(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, e := ReadDeliveryMetrics(r.Context(), db)
	if e != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}

func DeleteSESSource(ctx context.Context, db *pgxpool.Pool, id string) error {
	if !validProviderID(id) {
		return ErrDeliveryInput
	}
	tag, e := db.Exec(ctx, "DELETE FROM delivery_sources WHERE provider_id=$1", id)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return ErrDeliveryInput
	}
	return nil
}

func ReadMessageDelivery(ctx context.Context, db *pgxpool.Pool, id string) (map[string]any, error) {
	if !validProviderID(id) {
		return nil, ErrDeliveryInput
	}
	var status string
	var opens, clicks int64
	e := db.QueryRow(ctx, `SELECT delivery_status,
 (SELECT count(*) FROM tracking_observations o JOIN tracking_tokens t USING(token_hash) WHERE t.message_id=m.id AND t.kind='open'),
 (SELECT count(*) FROM tracking_observations o JOIN tracking_tokens t USING(token_hash) WHERE t.message_id=m.id AND t.kind='click')
 FROM messages m WHERE m.id=$1`, id).Scan(&status, &opens, &clicks)
	if e != nil {
		return nil, e
	}
	return map[string]any{"id": id, "delivery_status": status, "observed_opens": opens, "observed_clicks": clicks}, nil
}
func (s *Service) messageDelivery(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if s.Access.Authorize(r, r.PathValue("tenant"), ws, "messages:read", false) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	out, e := ReadMessageDelivery(r.Context(), db, r.PathValue("message"))
	if e != nil {
		http.NotFound(w, r)
		return
	}
	response(w, 200, out)
}

func ReadSESSource(ctx context.Context, db *pgxpool.Pool, id string) (map[string]string, error) {
	if !validProviderID(id) {
		return nil, ErrDeliveryInput
	}
	var topic string
	e := db.QueryRow(ctx, "SELECT topic_arn FROM delivery_sources WHERE provider_id=$1", id).Scan(&topic)
	if errors.Is(e, pgx.ErrNoRows) {
		return map[string]string{"topic_arn": ""}, nil
	}
	if e != nil {
		return nil, e
	}
	return map[string]string{"topic_arn": topic}, nil
}
func (s *Service) readSESSource(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, e := ReadSESSource(r.Context(), db, r.PathValue("provider"))
	if e != nil {
		deliveryError(w, e)
		return
	}
	response(w, 200, out)
}
