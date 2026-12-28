package messaging

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/marketing"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ProcessOne claims at most one job. Expired in-flight deliveries are marked
// unknown rather than resent: SMTP may have accepted them before a crash.
func (s *Service) ProcessOne(ctx context.Context, db *pgxpool.Pool, ws string) error {
	_, err := s.processOne(ctx, db, ws)
	return err
}
func (s *Service) processOne(ctx context.Context, db *pgxpool.Pool, ws string) (processed bool, err error) {
	stage := "claim"
	defer func() {
		if err != nil {
			err = &deliveryStageError{stage, err}
		}
	}()
	// Hold a shared session lock through SMTP. Switching test mode takes the
	// exclusive lock, so it only becomes effective after in-flight sends finish.
	gate, err := db.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		if gate != nil {
			gate.Release()
		}
	}()
	discardGate := func(closeCtx context.Context) {
		if gate != nil {
			conn := gate.Hijack()
			gate = nil
			_ = conn.Close(closeCtx)
		}
	}
	if _, err = gate.Exec(ctx, "SELECT pg_advisory_lock_shared(81492033)"); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		discardGate(closeCtx)
		cancel()
		return false, err
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if gate == nil {
			return
		}
		if _, e := gate.Exec(unlockCtx, "SELECT pg_advisory_unlock_shared(81492033)"); e != nil {
			discardGate(unlockCtx)
		}
	}()
	tx, err := gate.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, `WITH expired AS (
 SELECT message_id FROM delivery_jobs WHERE lease_until<now() FOR UPDATE SKIP LOCKED
 ), marked AS (UPDATE messages SET status='unknown' WHERE id IN (SELECT message_id FROM expired) RETURNING id)
 DELETE FROM delivery_jobs WHERE message_id IN (SELECT id FROM marked)`); err != nil {
		return false, err
	}
	var id, to, subject, body, textBody, token string
	var envelope Envelope
	var attachmentRaw []byte
	var released, tracking, webVersion bool
	var campaign, contact, list, chosenProvider *string
	var attempts int
	err = tx.QueryRow(ctx, `SELECT m.id,m.recipient,m.subject,m.html,COALESCE(m.text_body,''),j.attempts,m.released_once,m.tracking_requested,m.campaign_id::text,m.campaign_contact_id::text,m.campaign_list_id::text,COALESCE(m.requested_provider_id,m.campaign_provider_id)::text,m.cc,m.bcc,m.reply_to,m.attachments,m.web_version_requested FROM delivery_jobs j
 JOIN messages m ON m.id=j.message_id WHERE j.available_at<=now() AND j.lease_until IS NULL
 AND m.status='queued' AND (m.campaign_id IS NULL OR EXISTS(SELECT 1 FROM campaigns c WHERE c.id=m.campaign_id AND c.status='running')) ORDER BY (m.campaign_id IS NOT NULL),j.available_at FOR UPDATE OF j SKIP LOCKED LIMIT 1`).Scan(&id, &to, &subject, &body, &textBody, &attempts, &released, &tracking, &campaign, &contact, &list, &chosenProvider, &envelope.CC, &envelope.BCC, &envelope.ReplyTo, &attachmentRaw, &webVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, tx.Commit(ctx)
	}
	if err != nil {
		return false, err
	}
	stage = "attachments"
	if json.Unmarshal(attachmentRaw, &envelope.Attachments) != nil {
		return false, errors.New("invalid stored attachments")
	}
	stage = "settings"
	var testMode bool
	if err = tx.QueryRow(ctx, "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&testMode); err != nil {
		return false, err
	}
	if testMode && !released {
		if _, err = tx.Exec(ctx, "UPDATE messages SET status='held' WHERE id=$1", id); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, "DELETE FROM delivery_jobs WHERE message_id=$1", id); err != nil {
			return false, err
		}
		return true, tx.Commit(ctx)
	}
	if campaign != nil {
		var acquired bool
		if err = gate.QueryRow(ctx, "SELECT pg_try_advisory_lock_shared(hashtextextended($1,72891))", *campaign).Scan(&acquired); err != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			discardGate(closeCtx)
			cancel()
			return false, err
		}
		if !acquired {
			return false, nil
		}
		defer func() {
			unlockCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if gate == nil {
				return
			}
			if _, e := gate.Exec(unlockCtx, "SELECT pg_advisory_unlock_shared(hashtextextended($1,72891))", *campaign); e != nil {
				discardGate(unlockCtx)
			}
		}()
		var running bool
		if err = tx.QueryRow(ctx, "SELECT status='running' FROM campaigns WHERE id=$1", *campaign).Scan(&running); err != nil {
			return false, err
		}
		if !running {
			return false, nil
		}
	}
	stage = "suppression"
	// Serialize suppression updates with the actual SMTP attempt.
	address, parseErr := mail.ParseAddress(to)
	if parseErr != nil {
		return false, parseErr
	}
	email := strings.ToLower(address.Address)
	recipients := append([]string{email}, envelope.CC...)
	recipients = append(recipients, envelope.BCC...)
	sort.Strings(recipients)
	for _, recipient := range recipients {
		if _, err = gate.Exec(ctx, "SELECT pg_advisory_lock(hashtextextended($1,49217))", recipient); err != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			discardGate(closeCtx)
			cancel()
			return false, err
		}
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if gate == nil {
			return
		}
		for _, recipient := range recipients {
			if _, e := gate.Exec(unlockCtx, "SELECT pg_advisory_unlock(hashtextextended($1,49217))", recipient); e != nil {
				discardGate(unlockCtx)
				return
			}
		}
	}()
	var blocked bool
	for _, recipient := range recipients {
		var excluded bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM contact_exclusions WHERE email_hash=ANY($1::bytea[])
         AND scope='*' AND reason IN ('hard_bounce','complaint','deleted'))`, s.Vault.Fingerprints("contact-exclusion:"+ws, recipient)).Scan(&excluded); err != nil {
			return false, err
		}
		blocked = blocked || excluded
	}
	if campaign != nil || contact != nil || list != nil {
		eligible := false
		if contact != nil && list != nil {
			eligible, err = marketing.Eligible(ctx, tx, s.Vault, ws, *contact, email, *list)
			if err != nil {
				return false, err
			}
		}
		blocked = blocked || !eligible
	}
	if blocked {
		if _, err = tx.Exec(ctx, "UPDATE messages SET status='failed',delivery_status='suppressed' WHERE id=$1", id); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, "DELETE FROM delivery_jobs WHERE message_id=$1", id); err != nil {
			return false, err
		}
		return true, tx.Commit(ctx)
	}
	stage = "provider"
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(81492034)"); err != nil {
		return false, err
	}
	var providerID string
	var rawConfig, sealed []byte
	providerQuery := "SELECT id,config,secret FROM smtp_providers WHERE id=COALESCE((SELECT provider_id FROM provider_roles WHERE purpose='transactional'),(SELECT id FROM smtp_providers WHERE is_default))"
	var providerArgs []any
	if chosenProvider != nil {
		providerQuery = "SELECT id,config,secret FROM smtp_providers WHERE id=$1"
		providerArgs = []any{*chosenProvider}
	}
	providerErr := tx.QueryRow(ctx, providerQuery, providerArgs...).Scan(&providerID, &rawConfig, &sealed)
	if providerErr != nil && !errors.Is(providerErr, pgx.ErrNoRows) {
		return false, providerErr
	}
	failCode := ""
	if errors.Is(providerErr, pgx.ErrNoRows) {
		failCode = "provider_unavailable"
	}
	var config SMTPConfig
	var password []byte
	if providerErr == nil {
		if json.Unmarshal(rawConfig, &config) != nil {
			providerErr = errors.New("invalid provider")
			failCode = "smtp_config_invalid"
		} else {
			password, providerErr = s.Vault.Open(sealed, "smtp:"+ws)
			if providerErr != nil {
				failCode = "smtp_secret_unreadable"
			}
		}
	}
	stage = "sender"
	if providerErr == nil {
		allowed, err := senderAllowed(ctx, tx, config.From)
		if err != nil {
			return false, err
		}
		if !allowed {
			providerErr = ErrSenderConflict
			failCode = "sender_not_allowed"
		}
	}
	stage = "rate"
	// Per-provider rate limit shared by transactional and campaign messages.
	if providerErr == nil {
		rate := config.RatePerSecond
		if rate <= 0 {
			rate = 10
		}
		var reserved bool
		err = tx.QueryRow(ctx, `INSERT INTO provider_send_rate(provider_id,next_at) VALUES($1,clock_timestamp()+($2::double precision * interval '1 second'))
       ON CONFLICT(provider_id) DO UPDATE SET next_at=clock_timestamp()+($2::double precision * interval '1 second')
       WHERE provider_send_rate.next_at<=clock_timestamp() RETURNING true`, providerID, 1.0/float64(rate)).Scan(&reserved)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, tx.Commit(ctx)
		}
		if err != nil {
			return false, err
		}
	}
	stage = "provider_update"
	if providerErr == nil {
		if _, err = tx.Exec(ctx, "UPDATE messages SET provider_id=$2 WHERE id=$1", id, providerID); err != nil {
			return false, err
		}
	}
	stage = "tracking"
	body, err = s.prepareTracking(ctx, tx, ws, id, email, body, tracking)
	if err != nil {
		return false, err
	}
	if webVersion {
		var ok bool
		body, ok, err = s.prepareWebVersion(ctx, tx, ws, id, body)
		if err != nil {
			return false, err
		}
		if !ok {
			if _, err = tx.Exec(ctx, "UPDATE messages SET status='failed',delivery_status='web_version_disabled' WHERE id=$1", id); err != nil {
				return false, err
			}
			if _, err = tx.Exec(ctx, "DELETE FROM delivery_jobs WHERE message_id=$1", id); err != nil {
				return false, err
			}
			return true, tx.Commit(ctx)
		}
	}
	stage = "lease"
	if err = tx.QueryRow(ctx, `UPDATE delivery_jobs SET lease_until=now()+interval '60 seconds',
 lease_token=gen_random_uuid(),attempts=attempts+1 WHERE message_id=$1 RETURNING lease_token`, id).Scan(&token); err != nil {
		return false, err
	}
	if _, err = tx.Exec(ctx, "UPDATE messages SET status='processing' WHERE id=$1", id); err != nil {
		return false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	stage = "send"
	attempt := deliveryAttempt{result: permanent, code: failCode}
	if providerErr == nil {
		sendCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		if config.providerType() == "test" {
			attempt = deliveryAttempt{result: accepted}
		} else if config.providerType() == "smtp" {
			attempt = attemptSMTP(sendCtx, config, string(password), to, subject, body, textBody, false, nil, id, envelope)
		} else {
			attempt = attemptNative(sendCtx, config, string(password), to, subject, body, textBody, id, envelope, false, nativeHTTP)
		}
		cancel()
	}
	result := attempt.result
	status := "failed"
	switch result {
	case accepted:
		status = "accepted"
		attempt.code = ""
		attempt.smtp = 0
	case unknown:
		status = "unknown"
	case transient:
		if attempts < 4 {
			status = "queued"
		}
	}
	if status == "failed" && result == transient && attempt.code == "" {
		attempt.code = "smtp_temporary"
	}
	if (status == "failed" || status == "unknown") && attempt.code == "" {
		attempt.code = "operation_failed"
	}
	stage = "finish"
	finish, err := db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer finish.Rollback(context.Background())
	var locked string
	err = finish.QueryRow(ctx, "SELECT message_id FROM delivery_jobs WHERE message_id=$1 AND lease_token=$2 FOR UPDATE", id, token).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var smtpCode any
	if attempt.smtp > 0 {
		smtpCode = attempt.smtp
	}
	if _, err = finish.Exec(ctx, "UPDATE messages SET status=$2,failure_retryable=$3,failure_code=$4,smtp_code=$5 WHERE id=$1", id, status, result == transient && status == "failed", attempt.code, smtpCode); err != nil {
		return false, err
	}
	if status == "queued" {
		_, err = finish.Exec(ctx, "UPDATE delivery_jobs SET lease_until=NULL,lease_token=NULL,available_at=now()+($2 * interval '1 second') WHERE message_id=$1", id, 30*(1<<attempts))
	} else {
		_, err = finish.Exec(ctx, "DELETE FROM delivery_jobs WHERE message_id=$1", id)
	}
	if err != nil {
		return false, err
	}
	return true, finish.Commit(ctx)
}

func (s *Service) Run(ctx context.Context, access *workspaceaccess.Service) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	type cached struct {
		pool        *pgxpool.Pool
		fingerprint [32]byte
		used        time.Time
	}
	pools := map[string]cached{}
	defer func() {
		for _, v := range pools {
			v.pool.Close()
		}
	}()
	cursor := "00000000-0000-0000-0000-000000000000"
	for {
		rows, err := access.System.Query(ctx, `SELECT tenant_id,id,secret_ref FROM workspaces
   WHERE state='active' AND id>$1::uuid ORDER BY id LIMIT 32`, cursor)
		type workspace struct {
			tenant, id string
			secret     []byte
		}
		var list []workspace
		if err != nil && ctx.Err() == nil {
			slog.Error("workspace polling failed")
		}
		if err == nil {
			for rows.Next() {
				var x workspace
				if rows.Scan(&x.tenant, &x.id, &x.secret) == nil {
					list = append(list, x)
				}
			}
			rows.Close()
		}
		if len(list) == 0 {
			cursor = "00000000-0000-0000-0000-000000000000"
		}
		for _, x := range list {
			if ctx.Err() != nil {
				return
			}
			cursor = x.id
			fp := sha256.Sum256(x.secret)
			v, ok := pools[x.id]
			if ok && v.fingerprint != fp {
				v.pool.Close()
				delete(pools, x.id)
				ok = false
			}
			if !ok {
				if len(pools) >= 32 {
					var oldest string
					var at time.Time
					for id, p := range pools {
						if oldest == "" || p.used.Before(at) {
							oldest = id
							at = p.used
						}
					}
					pools[oldest].pool.Close()
					delete(pools, oldest)
				}
				pool, e := access.OpenForWorker(ctx, x.tenant, x.id)
				if e != nil {
					slog.Warn("workspace unavailable", "workspace_id", x.id)
					continue
				}
				v = cached{pool: pool, fingerprint: fp}
			}
			if s.BeforeProcess != nil {
				if e := s.BeforeProcess(ctx, v.pool, x.id); e != nil && ctx.Err() == nil {
					slog.Error("campaign scheduling failed", "workspace_id", x.id)
				}
			}
			for i := 0; i < 20; i++ {
				processed, e := s.processOne(ctx, v.pool, x.id)
				if e != nil && ctx.Err() == nil {
					slog.Error("delivery processing failed", "workspace_id", x.id, "error_kind", deliveryErrorKind(e))
				}
				if e != nil || !processed {
					break
				}
			}
			v.used = time.Now()
			pools[x.id] = v
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type deliveryStageError struct {
	stage string
	err   error
}

func (e *deliveryStageError) Error() string { return fmt.Sprintf("%s: %v", e.stage, e.err) }
func (e *deliveryStageError) Unwrap() error { return e.err }

// deliveryErrorKind exposes only structured error categories, never SQL values.
func deliveryErrorKind(err error) string {
	var stage *deliveryStageError
	prefix := ""
	if errors.As(err, &stage) {
		prefix = stage.stage + "_"
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return prefix + "postgres_" + pg.Code
	}
	var scan pgx.ScanArgError
	if errors.As(err, &scan) {
		return prefix + "scan"
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return prefix + "no_rows"
	}
	text := err.Error()
	for _, kind := range []string{"failed to encode", "unable to encode", "invalid stored attachments", "cannot find encode plan", "cannot scan", "context deadline"} {
		if strings.Contains(text, kind) {
			return prefix + strings.ReplaceAll(kind, " ", "_")
		}
	}
	return prefix + "internal"
}
