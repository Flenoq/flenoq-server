package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrProviderInvalid    = errors.New("invalid provider")
	ErrProviderNotFound   = errors.New("provider not found")
	ErrProviderConflict   = errors.New("provider configuration conflict")
	ErrProviderConnection = errors.New("SMTP connection failed")
)

// ProviderProbeError classifies a connection test without including credentials
// or raw server replies.
type ProviderProbeError struct {
	Code string
}

func (e ProviderProbeError) Error() string {
	if e.Code == "" {
		return ErrProviderConnection.Error()
	}
	return e.Code
}

func (e ProviderProbeError) Unwrap() error { return ErrProviderConnection }

func probeError(code string) error {
	return ProviderProbeError{Code: code}
}

type ProviderView struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Default bool       `json:"is_default"`
	Config  SMTPConfig `json:"config"`
}
type ProviderInput struct {
	Name string `json:"name"`
	SMTPConfig
	Password string `json:"password,omitempty"`
}
type ProviderCheckInput struct {
	ProviderInput
	ProviderID string `json:"provider_id,omitempty"`
}

func validateProviderInput(b *ProviderInput) error {
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 120 || !b.validProvider() || len(b.Password) > 8192 || strings.ContainsAny(b.Password, "\r\n") || ((b.providerType() == "smtp" && b.Username == "") || b.providerType() == "test") && b.Password != "" {
		return ErrProviderInvalid
	}
	return nil
}
func sameProviderIdentity(old, next SMTPConfig) bool {
	return old.providerType() == next.providerType() && old.Region == next.Region && old.Domain == next.Domain && old.Username == next.Username && old.Host == next.Host && old.Port == next.Port && old.TLS == next.TLS
}

func validProviderID(id string) bool { var u pgtype.UUID; return u.Scan(id) == nil && u.Valid }

func ListProviders(ctx context.Context, db *pgxpool.Pool) ([]ProviderView, error) {
	rows, err := db.Query(ctx, "SELECT id,name,is_default,config FROM smtp_providers ORDER BY is_default DESC,name,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ProviderView{}
	for rows.Next() {
		var p ProviderView
		var raw []byte
		if err = rows.Scan(&p.ID, &p.Name, &p.Default, &raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &p.Config); err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, rows.Err()
}
func GetProvider(ctx context.Context, db *pgxpool.Pool, id string) (ProviderView, error) {
	var p ProviderView
	var raw []byte
	if !validProviderID(id) {
		return p, ErrProviderNotFound
	}
	err := db.QueryRow(ctx, "SELECT id,name,is_default,config FROM smtp_providers WHERE id=$1", id).Scan(&p.ID, &p.Name, &p.Default, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrProviderNotFound
	}
	if err != nil {
		return p, err
	}
	err = json.Unmarshal(raw, &p.Config)
	return p, err
}

// SaveProvider preserves a stored password only for the same SMTP endpoint and
// identity. Changing either requires a newly supplied password.
func (s *Service) SaveProvider(ctx context.Context, db *pgxpool.Pool, ws, id string, b ProviderInput) (string, error) {
	if err := validateProviderInput(&b); err != nil {
		return "", err
	}
	if id != "" && !validProviderID(id) {
		return "", ErrProviderNotFound
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492034)"); err != nil {
		return "", err
	}
	var sealed []byte
	if id != "" {
		var pending bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM messages WHERE requested_provider_id=$1 AND status IN ('queued','processing','held'))", id).Scan(&pending); err != nil {
			return "", err
		}
		if pending {
			return "", ErrProviderConflict
		}
		var raw []byte
		err = tx.QueryRow(ctx, "SELECT config,secret FROM smtp_providers WHERE id=$1 FOR UPDATE", id).Scan(&raw, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrProviderNotFound
		}
		if err != nil {
			return "", err
		}
		var old SMTPConfig
		if json.Unmarshal(raw, &old) != nil {
			return "", ErrProviderInvalid
		}
		if old.providerType() != b.providerType() {
			if _, err = tx.Exec(ctx, "DELETE FROM native_delivery_sources WHERE provider_id=$1", id); err != nil {
				return "", err
			}
			if _, err = tx.Exec(ctx, "DELETE FROM native_delivery_receipts WHERE provider_id=$1", id); err != nil {
				return "", err
			}
		}
		if (b.Username != "" || b.needsSecret()) && b.Password == "" {
			if !sameProviderIdentity(old, b.SMTPConfig) {
				return "", ErrProviderConflict
			}
		} else {
			sealed = nil
		}
	} else if (b.Username != "" || b.needsSecret()) && b.Password == "" {
		return "", ErrProviderInvalid
	}
	if sealed == nil {
		sealed, err = s.Vault.Seal([]byte(b.Password), "smtp:"+ws)
		if err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(b.SMTPConfig)
	if err != nil {
		return "", err
	}
	if id == "" {
		err = tx.QueryRow(ctx, `INSERT INTO smtp_providers(name,config,secret,is_default)
    VALUES($1,$2,$3,NOT EXISTS(SELECT 1 FROM smtp_providers WHERE is_default)) RETURNING id`, b.Name, raw, sealed).Scan(&id)
	} else {
		_, err = tx.Exec(ctx, "UPDATE smtp_providers SET name=$2,config=$3,secret=$4 WHERE id=$1", id, b.Name, raw, sealed)
	}
	if err != nil {
		return "", err
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return id, nil
}
func SetDefaultProvider(ctx context.Context, db *pgxpool.Pool, id string) error {
	if !validProviderID(id) {
		return ErrProviderNotFound
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492034)"); err != nil {
		return err
	}
	var found string
	if err = tx.QueryRow(ctx, "SELECT id FROM smtp_providers WHERE id=$1", id).Scan(&found); errors.Is(err, pgx.ErrNoRows) {
		return ErrProviderNotFound
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE smtp_providers SET is_default=false WHERE is_default"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE smtp_providers SET is_default=true WHERE id=$1", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func DeleteProvider(ctx context.Context, db *pgxpool.Pool, id string) error {
	if !validProviderID(id) {
		return ErrProviderNotFound
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492034)"); err != nil {
		return err
	}
	var isDefault bool
	if err = tx.QueryRow(ctx, "SELECT is_default FROM smtp_providers WHERE id=$1 FOR UPDATE", id).Scan(&isDefault); errors.Is(err, pgx.ErrNoRows) {
		return ErrProviderNotFound
	}
	if err != nil {
		return err
	}
	var referenced bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM provider_roles WHERE provider_id=$1::uuid) OR EXISTS(SELECT 1 FROM campaigns WHERE definition->>'provider_id'=$1::text
	 AND status IN ('scheduled','running','paused')) OR EXISTS(SELECT 1 FROM messages
	 WHERE (campaign_provider_id=$1::uuid OR requested_provider_id=$1::uuid) AND status IN ('queued','processing','held'))`, id).Scan(&referenced); err != nil {
		return err
	}
	if referenced {
		return ErrProviderConflict
	}
	if isDefault {
		var other, busy bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM smtp_providers WHERE id<>$1)", id).Scan(&other); err != nil {
			return err
		}
		if other {
			return ErrProviderConflict
		} // Select a replacement first.
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM messages WHERE status IN ('queued','processing','held'))").Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrProviderConflict
		}
	}
	if _, err = tx.Exec(ctx, "DELETE FROM smtp_providers WHERE id=$1", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Service) TestProvider(ctx context.Context, db *pgxpool.Pool, ws, id string) error {
	if !validProviderID(id) {
		return ErrProviderNotFound
	}
	var raw, blob []byte
	var config SMTPConfig
	err := db.QueryRow(ctx, "SELECT config,secret FROM smtp_providers WHERE id=$1", id).Scan(&raw, &blob)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrProviderNotFound
	}
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, &config) != nil {
		return ErrProviderInvalid
	}
	password, err := s.Vault.Open(blob, "smtp:"+ws)
	if err != nil {
		return probeError("smtp_secret_unreadable")
	}
	return testProviderConfig(ctx, config, string(password))
}

// CheckProvider tests a draft configuration without persisting it. An empty
// password reuses the stored secret only for the same endpoint and identity.
func (s *Service) CheckProvider(ctx context.Context, db *pgxpool.Pool, ws, id string, b ProviderInput) error {
	if err := validateProviderInput(&b); err != nil {
		return err
	}
	if id != "" && !validProviderID(id) {
		return ErrProviderNotFound
	}
	password := b.Password
	if (b.Username != "" || b.needsSecret()) && password == "" {
		if id == "" || db == nil {
			return ErrProviderInvalid
		}
		var raw, blob []byte
		err := db.QueryRow(ctx, "SELECT config,secret FROM smtp_providers WHERE id=$1", id).Scan(&raw, &blob)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrProviderNotFound
		}
		if err != nil {
			return err
		}
		var old SMTPConfig
		if json.Unmarshal(raw, &old) != nil {
			return ErrProviderInvalid
		}
		if !sameProviderIdentity(old, b.SMTPConfig) {
			return ErrProviderConflict
		}
		plain, err := s.Vault.Open(blob, "smtp:"+ws)
		if err != nil {
			return probeError("smtp_secret_unreadable")
		}
		password = string(plain)
	}
	return testProviderConfig(ctx, b.SMTPConfig, password)
}
func testProviderConfig(ctx context.Context, config SMTPConfig, password string) error {
	if config.providerType() == "test" {
		return nil
	}
	if config.providerType() == "smtp" {
		return probeSMTP(ctx, config, password)
	}
	return probeNative(ctx, config, password, nativeHTTP)
}
func providerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrProviderInvalid):
		http.Error(w, "invalid provider", 400)
	case errors.Is(err, ErrProviderNotFound):
		http.Error(w, "provider not found", 404)
	case errors.Is(err, ErrProviderConflict):
		http.Error(w, "provider conflict", 409)
	case errors.Is(err, ErrProviderConnection):
		code := "provider_connection_failed"
		var probe ProviderProbeError
		if errors.As(err, &probe) && probe.Code != "" {
			code = probe.Code
		}
		response(w, 502, map[string]string{"code": code})
	default:
		failed(w)
	}
}
func (s *Service) listProviders(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	items, err := ListProviders(r.Context(), db)
	if err != nil {
		providerError(w, err)
		return
	}
	response(w, 200, map[string]any{"items": items})
}
func (s *Service) getProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	item, err := GetProvider(r.Context(), db, r.PathValue("provider"))
	if err != nil {
		providerError(w, err)
		return
	}
	response(w, 200, item)
}
func (s *Service) saveProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var b ProviderInput
	if !decode(w, r, &b) {
		return
	}
	id, err := s.SaveProvider(r.Context(), db, ws, r.PathValue("provider"), b)
	if err != nil {
		providerError(w, err)
		return
	}
	response(w, 200, map[string]string{"id": id})
}
func (s *Service) defaultProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if err := SetDefaultProvider(r.Context(), db, r.PathValue("provider")); err != nil {
		providerError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) deleteProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if err := DeleteProvider(r.Context(), db, r.PathValue("provider")); err != nil {
		providerError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) testNamedProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if err := s.TestProvider(r.Context(), db, ws, r.PathValue("provider")); err != nil {
		providerError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Service) checkProvider(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var b ProviderCheckInput
	if !decode(w, r, &b) {
		return
	}
	if err := s.CheckProvider(r.Context(), db, ws, b.ProviderID, b.ProviderInput); err != nil {
		providerError(w, err)
		return
	}
	w.WriteHeader(204)
}

// SetProviderPurpose selects a provider independently for transactional or marketing
// traffic. Existing in-flight messages keep their selected provider.
func SetProviderPurpose(ctx context.Context, db *pgxpool.Pool, id, purpose string) error {
	if !validProviderID(id) {
		return ErrProviderNotFound
	}
	if purpose != "transactional" && purpose != "marketing" {
		return ErrProviderInvalid
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492034)"); err != nil {
		return err
	}
	var found string
	if err = tx.QueryRow(ctx, "SELECT id FROM smtp_providers WHERE id=$1", id).Scan(&found); errors.Is(err, pgx.ErrNoRows) {
		return ErrProviderNotFound
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO provider_roles(purpose,provider_id) VALUES($1,$2) ON CONFLICT(purpose) DO UPDATE SET provider_id=excluded.provider_id`, purpose, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func ProviderPurposes(ctx context.Context, db *pgxpool.Pool) (map[string]string, error) {
	rows, err := db.Query(ctx, "SELECT purpose,provider_id FROM provider_roles")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]string{}
	for rows.Next() {
		var purpose, id string
		if err = rows.Scan(&purpose, &id); err != nil {
			return nil, err
		}
		result[purpose] = id
	}
	return result, rows.Err()
}

// DefaultProviderForPurpose resolves a configured purpose, falling back only
// to the legacy default when no purpose has been selected.
func DefaultProviderForPurpose(ctx context.Context, db *pgxpool.Pool, purpose string) (string, error) {
	if purpose != "transactional" && purpose != "marketing" {
		return "", ErrProviderInvalid
	}
	var id string
	err := db.QueryRow(ctx, `SELECT id FROM smtp_providers WHERE id=COALESCE(
  (SELECT provider_id FROM provider_roles WHERE purpose=$1),
  (SELECT id FROM smtp_providers WHERE is_default))`, purpose).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrProviderNotFound
	}
	return id, err
}
