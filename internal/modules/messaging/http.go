package messaging

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	Access        *workspaceaccess.Service
	Vault         *secrets.Vault
	Origin        string
	BeforeProcess func(context.Context, *pgxpool.Pool, string) error
}
type operation func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)

func (s *Service) route(permission string, mutate bool, fn operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
		db, release, err := s.Access.Acquire(r, tenant, ws, permission, mutate)
		if err != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, ws)
	}
}
func (s *Service) Register(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}"
	s.registerDelivery(m, p)
	s.registerContentPreview(m, p)
	m.HandleFunc("GET "+p+"/provider-purposes", s.route("providers:read", false, s.providerPurposes))
	m.HandleFunc("PUT "+p+"/provider-purposes/{purpose}", s.route("providers:manage", true, s.setProviderPurpose))

	m.HandleFunc("PUT "+p+"/smtp", s.route("providers:manage", true, s.provider))
	m.HandleFunc("GET "+p+"/providers", s.route("providers:read", false, s.listProviders))
	m.HandleFunc("POST "+p+"/providers", s.route("providers:manage", true, s.saveProvider))
	m.HandleFunc("POST "+p+"/providers/check", s.route("providers:manage", true, s.checkProvider))
	m.HandleFunc("GET "+p+"/providers/{provider}", s.route("providers:read", false, s.getProvider))
	m.HandleFunc("DELETE "+p+"/providers/{provider}", s.route("providers:manage", true, s.deleteProvider))
	m.HandleFunc("PUT "+p+"/providers/{provider}", s.route("providers:manage", true, s.saveProvider))
	m.HandleFunc("POST "+p+"/providers/{provider}/default", s.route("providers:manage", true, s.defaultProvider))
	m.HandleFunc("POST "+p+"/providers/{provider}/test", s.route("providers:manage", true, s.testNamedProvider))
	m.HandleFunc("POST "+p+"/providers/{provider}/ses-reputation/check", s.route("providers:manage", true, s.sesReputation))
	m.HandleFunc("GET "+p+"/smtp", s.route("providers:manage", false, s.readProvider))
	m.HandleFunc("POST "+p+"/smtp/test", s.route("providers:manage", true, s.testProvider))
	m.HandleFunc("GET "+p+"/test-mode", s.route("test:read", false, s.testMode))
	m.HandleFunc("PUT "+p+"/test-mode", s.route("test:manage", true, s.setTestMode))
	m.HandleFunc("GET "+p+"/messages/{message}/preview", s.route("test:manage", false, s.previewHeld))
	m.HandleFunc("POST "+p+"/messages/{message}/release", s.route("test:manage", true, s.releaseHeld))
	m.HandleFunc("POST "+p+"/messages/{message}/discard", s.route("test:manage", true, s.discardHeld))
	m.HandleFunc("POST "+p+"/messages/{message}/retry", s.route("messages:send", true, s.retryMessage))
	m.HandleFunc("POST "+p+"/templates/compile", s.route("templates:write", true, s.compileDraft))
	m.HandleFunc("POST "+p+"/templates/{template}/render", s.route("templates:write", true, s.render))
	m.HandleFunc("GET "+p+"/messages", s.route("messages:read", false, s.history))
	m.HandleFunc("POST "+p+"/templates", s.route("templates:write", true, s.template))
	m.HandleFunc("GET "+p+"/templates", s.route("templates:read", false, s.listTemplates))
	m.HandleFunc("GET "+p+"/templates/{template}", s.route("templates:read", false, s.readTemplate))
	m.HandleFunc("PUT "+p+"/templates/{template}", s.route("templates:write", true, s.template))
	m.HandleFunc("GET "+p+"/blocks", s.route("templates:read", false, s.listBlocks))
	m.HandleFunc("GET "+p+"/blocks/{block}", s.route("templates:read", false, s.getBlock))
	m.HandleFunc("PUT "+p+"/blocks/{block}", s.route("templates:write", true, s.putBlock))
	m.HandleFunc("GET "+p+"/notifications", s.route("templates:read", false, s.listNotifications))
	m.HandleFunc("GET "+p+"/notifications/{notification}", s.route("templates:read", false, s.getNotification))
	m.HandleFunc("PUT "+p+"/notifications/{notification}", s.route("templates:write", true, s.putNotification))
	m.HandleFunc("POST "+p+"/messages", s.route("messages:send", true, s.send))
	m.HandleFunc("POST "+p+"/messages/test", s.route("messages:send", true, s.sendTest))
	m.HandleFunc("GET "+p+"/messages/{message}", s.route("messages:read", false, s.message))
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}
func response(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func failed(w http.ResponseWriter) { http.Error(w, "operation failed", 500) }
func (s *Service) provider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var b struct {
		SMTPConfig
		Password string `json:"password"`
	}
	if !decode(w, r, &b) {
		return
	}
	if !b.Valid() || (b.Username != "" && b.Password == "") {
		http.Error(w, "invalid provider", 400)
		return
	}
	sealed, err := s.Vault.Seal([]byte(b.Password), "smtp:"+ws)
	if err != nil {
		failed(w)
		return
	}
	config, err := json.Marshal(b.SMTPConfig)
	if err != nil {
		failed(w)
		return
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock(81492034)"); err != nil {
		failed(w)
		return
	}
	var pending bool
	if err = tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM messages m JOIN smtp_providers p
	 ON p.id=m.requested_provider_id WHERE p.is_default AND m.status IN ('queued','processing','held'))`).Scan(&pending); err != nil {
		failed(w)
		return
	}
	if pending {
		http.Error(w, "provider has pending messages", 409)
		return
	}
	_, err = tx.Exec(r.Context(), `INSERT INTO smtp_providers(name,config,secret,is_default) VALUES('smtp',$1,$2,true)
 ON CONFLICT (is_default) WHERE is_default DO UPDATE SET config=EXCLUDED.config,secret=EXCLUDED.secret`, config, sealed)
	if err != nil || tx.Commit(r.Context()) != nil {
		failed(w)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) loadProvider(ctx context.Context, db *pgxpool.Pool, ws string) (SMTPConfig, string, error) {
	var raw, blob []byte
	var c SMTPConfig
	if err := db.QueryRow(ctx, "SELECT config,secret FROM smtp_providers WHERE is_default").Scan(&raw, &blob); err != nil {
		return c, "", err
	}
	if json.Unmarshal(raw, &c) != nil {
		return c, "", errors.New("invalid provider")
	}
	password, err := s.Vault.Open(blob, "smtp:"+ws)
	if err != nil {
		return c, "", err
	}
	return c, string(password), nil
}
func (s *Service) testProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	c, p, err := s.loadProvider(r.Context(), db, ws)
	if err != nil {
		providerError(w, ErrProviderConnection)
		return
	}
	if err = testProviderConfig(r.Context(), c, p); err != nil {
		providerError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) template(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b TemplateInput
	if !decode(w, r, &b) {
		return
	}
	out, err := SaveTemplate(r.Context(), db, r.PathValue("template"), b)
	if errors.Is(err, ErrTemplateInvalid) {
		http.Error(w, "invalid template or MJML compiler unavailable", 400)
		return
	}
	if errors.Is(err, ErrTemplateNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 201, out)
}

type sendRequest struct {
	Provider          string             `json:"provider,omitempty"`
	ContactEnrichment *ContactEnrichment `json:"contact_enrichment,omitempty"`
	WebVersion        bool               `json:"web_version,omitempty"`
	Locale            string             `json:"locale,omitempty"`
	Envelope

	To           string            `json:"to"`
	Subject      string            `json:"subject"`
	HTML         string            `json:"html"`
	Version      string            `json:"template_version_id"`
	Variables    map[string]string `json:"variables"`
	Notification string            `json:"notification_id,omitempty"`
	Tracking     bool              `json:"tracking,omitempty"`
}

func (s *Service) send(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	s.sendMessage(w, r, db, "")
}

func (s *Service) sendTest(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if _, delegated := workspaceaccess.DelegatedActor(r.Context(), r.PathValue("tenant"), ws); delegated {
		http.Error(w, "forbidden", 403)
		return
	}
	actor, err := s.Access.HumanActor(r, r.PathValue("tenant"), ws, "test:manage", true)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	s.sendMessage(w, r, db, actor)
}

func (s *Service) sendMessage(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, testActor string) {
	key := r.Header.Get("Idempotency-Key")
	if key == "" || len(key) > 200 {
		http.Error(w, "idempotency key required", 400)
		return
	}
	var b sendRequest
	if !decode(w, r, &b) {
		return
	}
	if testActor != "" && (len(b.CC) > 0 || len(b.BCC) > 0) {
		http.Error(w, "test messages require a single recipient", 400)
		return
	}
	addr, err := mail.ParseAddress(b.To)
	if err != nil || strings.ContainsAny(b.To, "\r\n") {
		http.Error(w, "invalid recipient", 400)
		return
	}
	// Sending permission alone must never expose contact profile data.
	if b.ContactEnrichment != nil {
		if s.Access == nil || s.Access.Authorize(r, r.PathValue("tenant"), r.PathValue("workspace"), "contacts:read", false) != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		if (b.Version == "" && b.Notification == "") || len(b.CC) > 0 || len(b.BCC) > 0 {
			http.Error(w, "invalid contact enrichment", 400)
			return
		}
	}
	raw, _ := json.Marshal(b)
	if testActor != "" {
		raw = append([]byte("test-message:"), raw...)
	}
	hash := sha256.Sum256(raw)
	// Replay before resolving mutable definitions: a later update or disable must
	// not change the result of an already accepted request.
	var priorID, priorStatus string
	var priorHash []byte
	err = db.QueryRow(r.Context(), "SELECT id,status,request_hash FROM messages WHERE idempotency_key=$1", key).Scan(&priorID, &priorStatus, &priorHash)
	if err == nil {
		if string(priorHash) != string(hash[:]) {
			http.Error(w, "idempotency conflict", 409)
			return
		}
		response(w, 202, map[string]string{"id": priorID, "status": priorStatus})
		return
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		failed(w)
		return
	}
	if !validLocale(b.Locale) || (b.Locale != "" && b.Version == "" && b.Notification == "") {
		http.Error(w, "invalid locale", 400)
		return
	}
	if b.ContactEnrichment != nil {
		b.Variables, err = enrichVariables(r.Context(), db, b.ContactEnrichment, strings.ToLower(addr.Address), b.Variables)
		if errors.Is(err, errEnrichment) {
			http.Error(w, "invalid contact enrichment", 400)
			return
		}
		if err != nil {
			failed(w)
			return
		}
	}
	if b.Notification != "" {
		if b.Version != "" || b.Subject != "" || b.HTML != "" {
			http.Error(w, "ambiguous content", 400)
			return
		}
		b.Version, err = resolveNotification(r.Context(), db, b.Notification, b.Variables)
		if err != nil {
			http.Error(w, "notification unavailable or missing variables", 400)
			return
		}
	}
	if err = normalizeEnvelope(strings.ToLower(addr.Address), &b.Envelope); err != nil {
		http.Error(w, "invalid message envelope", 400)
		return
	}
	subject, body := b.Subject, b.HTML
	var textBody string
	if b.Version != "" {
		if subject != "" || body != "" {
			http.Error(w, "ambiguous content", 400)
			return
		}
		rendered, err := RenderVersionLocale(r.Context(), db, b.Version, b.Variables, b.Locale)
		if err != nil {
			http.Error(w, "template not found or invalid variables", 400)
			return
		}
		subject, body = rendered.Subject, rendered.HTML
		textBody = rendered.Text
	}
	if subject == "" || body == "" || strings.ContainsAny(subject, "\r\n") {
		http.Error(w, "invalid content", 400)
		return
	}
	if textBody == "" {
		textBody = plainText(body)
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		failed(w)
		return
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock_shared(81492034)"); err != nil {
		failed(w)
		return
	}
	var requestedProvider *string
	if b.Provider != "" {
		name := strings.TrimSpace(b.Provider)
		if name == "" || len(name) > 120 || strings.ContainsAny(name, "\r\n") {
			http.Error(w, "invalid provider", 400)
			return
		}
		var count int
		if err = tx.QueryRow(r.Context(), `SELECT count(*),(array_agg(id))[1]::text FROM smtp_providers WHERE lower(btrim(name))=lower($1)`, name).Scan(&count, &requestedProvider); err != nil {
			failed(w)
			return
		}
		if count != 1 || requestedProvider == nil {
			http.Error(w, "provider not found or ambiguous", 400)
			return
		}
	}
	// Serialize the mode decision with mode changes.
	if _, err = tx.Exec(r.Context(), "SELECT pg_advisory_xact_lock_shared(81492033)"); err != nil {
		failed(w)
		return
	}
	var testMode bool
	if err = tx.QueryRow(r.Context(), "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&testMode); err != nil {
		failed(w)
		return
	}
	if b.WebVersion {
		var enabled bool
		if err = tx.QueryRow(r.Context(), "SELECT enabled FROM web_version_settings WHERE singleton").Scan(&enabled); err != nil {
			failed(w)
			return
		}
		if !enabled || !validPublicOrigin(s.Origin) {
			http.Error(w, "web version not enabled", 400)
			return
		}
	}
	initial := "queued"
	if testMode {
		initial = "held"
	}
	var id, status string
	var existing []byte
	var version any
	if b.Version != "" {
		version = b.Version
	}
	if b.CC == nil {
		b.CC = []string{}
	}
	if b.BCC == nil {
		b.BCC = []string{}
	}
	if b.Attachments == nil {
		b.Attachments = []Attachment{}
	}
	attachments, err := json.Marshal(b.Attachments)
	if err != nil {
		failed(w)
		return
	}
	var notification any
	if b.Notification != "" {
		notification = b.Notification
	}
	err = tx.QueryRow(r.Context(), `INSERT INTO messages(idempotency_key,request_hash,template_version_id,recipient,subject,html,status,text_body,tracking_requested,notification_key,cc,bcc,reply_to,attachments,requested_locale,web_version_requested,requested_provider_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) ON CONFLICT(idempotency_key) DO NOTHING RETURNING id,status,request_hash`, key, hash[:], version, strings.ToLower(addr.Address), subject, body, initial, textBody, b.Tracking, notification, b.CC, b.BCC, b.ReplyTo, attachments, b.Locale, b.WebVersion, requestedProvider).Scan(&id, &status, &existing)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(r.Context(), "SELECT id,status,request_hash FROM messages WHERE idempotency_key=$1", key).Scan(&id, &status, &existing)
		if err != nil {
			failed(w)
			return
		}
		if string(existing) != string(hash[:]) {
			http.Error(w, "idempotency conflict", 409)
			return
		}
	} else if err != nil {
		failed(w)
		return
	} else {
		if testActor != "" {
			if _, err = tx.Exec(r.Context(), "INSERT INTO workspace_audit(actor_id,action,message_id) VALUES($1,'test-message-created',$2)", testActor, id); err != nil {
				failed(w)
				return
			}
		}
		if initial == "queued" {
			if _, err = tx.Exec(r.Context(), "INSERT INTO delivery_jobs(message_id) VALUES($1)", id); err != nil {
				failed(w)
				return
			}
		}
	}
	if tx.Commit(r.Context()) != nil {
		failed(w)
		return
	}
	response(w, 202, map[string]string{"id": id, "status": status})
}
func (s *Service) message(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, err := ReadMessage(r.Context(), db, r.PathValue("message"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	response(w, 200, out)
}

func (s *Service) providerPurposes(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, e := ProviderPurposes(r.Context(), db)
	if e != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
func (s *Service) setProviderPurpose(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b struct {
		Provider string `json:"provider_id"`
	}
	if !decode(w, r, &b) {
		return
	}
	if !validProviderID(b.Provider) || (r.PathValue("purpose") != "transactional" && r.PathValue("purpose") != "marketing") {
		http.Error(w, "invalid request", 400)
		return
	}
	if e := SetProviderPurpose(r.Context(), db, b.Provider, r.PathValue("purpose")); e != nil {
		http.Error(w, "provider unavailable", 400)
		return
	}
	w.WriteHeader(204)
}
