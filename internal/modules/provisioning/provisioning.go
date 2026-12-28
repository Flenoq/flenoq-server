package provisioning

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Worker requires a dedicated PostgreSQL provisioner connection, never the API role.
type Worker struct {
	System *pgxpool.Pool
	Admin  *pgx.ConnConfig
	Vault  *secrets.Vault
}

type credentials struct{ Database, User, Password string }

func ident(s string) string { return pgx.Identifier{s}.Sanitize() }

// Tick serializes provisioning across workers using a system database session lock.
// Credentials are persisted before creating external resources for crash recovery.
func (w *Worker) Tick(ctx context.Context) error {
	lock, err := w.System.Acquire(ctx)
	if err != nil {
		return err
	}
	defer lock.Release()
	var acquired bool
	if err = lock.QueryRow(ctx, "SELECT pg_try_advisory_lock(81492032)").Scan(&acquired); err != nil || !acquired {
		return err
	}
	defer func() { _, _ = lock.Exec(context.Background(), "SELECT pg_advisory_unlock(81492032)") }()
	var id, tenant, creator string
	err = lock.QueryRow(ctx, `SELECT w.id,w.tenant_id,w.created_by FROM workspace_jobs j JOIN workspaces w ON w.id=j.workspace_id
 WHERE j.available_at<=now() AND w.state IN ('requested','provisioning','migrating','failed') ORDER BY j.available_at LIMIT 1`).Scan(&id, &tenant, &creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	err = w.provision(ctx, lock, id, tenant, creator)
	if err != nil {
		_, _ = lock.Exec(ctx, "UPDATE workspaces SET state='failed' WHERE id=$1", id)
		_, _ = lock.Exec(ctx, "UPDATE workspace_jobs SET attempts=attempts+1,available_at=now()+interval '30 seconds',last_error='provisioning failed' WHERE workspace_id=$1", id)
		return errors.New("workspace provisioning failed")
	}
	return nil
}

func (w *Worker) provision(ctx context.Context, sys *pgxpool.Conn, id, tenant, creator string) error {
	// IDs originate from PostgreSQL uuid columns, never from client SQL identifiers.
	suffix := strings.ReplaceAll(id, "-", "")
	db, owner, runtime := "flq_d_"+suffix, "flq_o_"+suffix, "flq_r_"+suffix
	var blob []byte
	if err := sys.QueryRow(ctx, "SELECT secret_ref FROM workspaces WHERE id=$1", id).Scan(&blob); err != nil {
		return err
	}
	var cred credentials
	if len(blob) == 0 {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		cred = credentials{db, runtime, base64.RawURLEncoding.EncodeToString(b)}
		raw, err := json.Marshal(cred)
		if err != nil {
			return err
		}
		blob, err = w.Vault.Seal(raw, "workspace-db:"+id)
		if err != nil {
			return err
		}
		if _, err = sys.Exec(ctx, "UPDATE workspaces SET database_name=$2,secret_ref=$3,state='provisioning' WHERE id=$1", id, db, blob); err != nil {
			return err
		}
	} else {
		raw, err := w.Vault.Open(blob, "workspace-db:"+id)
		if err != nil {
			return err
		}
		if json.Unmarshal(raw, &cred) != nil || cred.Database != db || cred.User != runtime {
			return errors.New("invalid credentials")
		}
	}
	admin, err := pgx.ConnectConfig(ctx, w.Admin.Copy())
	if err != nil {
		return errors.New("provisioner connection failed")
	}
	defer admin.Close(ctx)
	marker := "flenoq-workspace:" + id
	tx, err := admin.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	for _, role := range []string{owner, runtime} {
		var comment *string
		err = tx.QueryRow(ctx, "SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname=$1", role).Scan(&comment)
		if err == nil {
			if comment == nil || *comment != marker {
				return errors.New("role collision")
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		sql := "CREATE ROLE " + ident(role) + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"
		if role == runtime {
			var literal string
			verifier, e := scramVerifier(cred.Password)
			if e != nil {
				return e
			}
			if err = tx.QueryRow(ctx, "SELECT quote_literal($1::text)", verifier).Scan(&literal); err != nil {
				return err
			}
			sql = "CREATE ROLE " + ident(role) + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD " + literal
		}
		if _, err = tx.Exec(ctx, sql); err != nil {
			return err
		}
		var literal string
		if err = tx.QueryRow(ctx, "SELECT quote_literal($1::text)", marker).Scan(&literal); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "COMMENT ON ROLE "+ident(role)+" IS "+literal); err != nil {
			return err
		}
	}
	var current string
	if err = tx.QueryRow(ctx, "SELECT current_user").Scan(&current); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "GRANT "+ident(owner)+" TO "+ident(current)+" WITH SET TRUE"); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	var actual string
	err = admin.QueryRow(ctx, "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=$1", db).Scan(&actual)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = admin.Exec(ctx, "CREATE DATABASE "+ident(db)+" OWNER "+ident(owner))
	} else if err == nil && actual != owner {
		return errors.New("database collision")
	}
	if err != nil {
		return err
	}
	if _, err = admin.Exec(ctx, "SET ROLE "+ident(owner)); err != nil {
		return err
	}
	if _, err = admin.Exec(ctx, "REVOKE ALL ON DATABASE "+ident(db)+" FROM PUBLIC"); err != nil {
		return err
	}
	if _, err = admin.Exec(ctx, "GRANT CONNECT ON DATABASE "+ident(db)+" TO "+ident(runtime)); err != nil {
		return err
	}
	if _, err = admin.Exec(ctx, "GRANT CONNECT ON DATABASE "+ident(db)+" TO "+ident(current)); err != nil {
		return err
	}
	cfg := w.Admin.Copy()
	cfg.Database = db
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if _, err = conn.Exec(ctx, "SET ROLE "+ident(owner)); err != nil {
		return err
	}
	if _, err = sys.Exec(ctx, "UPDATE workspaces SET state='migrating' WHERE id=$1", id); err != nil {
		return err
	}
	if err = database.Migrate(ctx, conn, "workspace"); err != nil {
		return err
	}
	if err = grantRuntime(ctx, conn, runtime); err != nil {
		return err
	}
	tx2, err := sys.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx2.Rollback(context.Background())
	if _, err = tx2.Exec(ctx, "INSERT INTO workspace_memberships(tenant_id,workspace_id,user_id,role) VALUES($1,$2,$3,'owner') ON CONFLICT DO NOTHING", tenant, id, creator); err != nil {
		return err
	}
	if _, err = tx2.Exec(ctx, "UPDATE workspaces SET state='active' WHERE id=$1", id); err != nil {
		return err
	}
	if _, err = tx2.Exec(ctx, "DELETE FROM workspace_jobs WHERE workspace_id=$1", id); err != nil {
		return err
	}
	return tx2.Commit(ctx)
}

func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if err := w.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("provisioning tick failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// String intentionally excludes credentials.
func (w *Worker) String() string { return fmt.Sprintf("workspace provisioner") }

func grantRuntime(ctx context.Context, conn *pgx.Conn, runtime string) error {
	var err error
	if _, err = conn.Exec(ctx, "GRANT USAGE ON SCHEMA public TO "+ident(runtime)); err != nil {
		return err
	}
	if _, err = conn.Exec(ctx, "GRANT SELECT, INSERT, UPDATE, DELETE ON smtp_providers, delivery_jobs, smtp_rate TO "+ident(runtime)); err != nil {
		return err
	}
	for _, grant := range []string{
		"GRANT SELECT ON flenoq_migrations TO ",
		"GRANT SELECT, INSERT, UPDATE ON templates TO ",
		"GRANT SELECT, INSERT ON template_versions, template_block_versions TO ",
		"GRANT SELECT, INSERT, UPDATE ON notification_definitions TO ",
		"GRANT SELECT, INSERT ON messages TO ",
		"GRANT UPDATE (status,released_once,recipient,subject,html,text_body,cc,bcc,reply_to,attachments,idempotency_key,request_hash,provider_id,delivery_status,campaign_id,campaign_contact_id,campaign_list_id,campaign_provider_id,campaign_not_before,failure_retryable,failure_code,smtp_code) ON messages TO ",
		"GRANT SELECT, UPDATE ON workspace_settings TO ",
		"GRANT SELECT, INSERT ON workspace_audit TO ",
		"GRANT SELECT, INSERT, UPDATE ON retention_policies, retention_jobs TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON assets TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON campaign_data_sources TO ",
		"GRANT SELECT, INSERT, DELETE, UPDATE (sealed_values) ON campaign_data_snapshots TO ",
		"GRANT SELECT, UPDATE ON web_version_settings TO ",
		"GRANT SELECT, INSERT, DELETE ON web_versions TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON turnstile_settings TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON senders, sender_policy, workspace_brand TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON webhook_endpoints, webhook_deliveries TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON provider_roles, native_delivery_sources TO ",
		"GRANT SELECT, INSERT, DELETE ON native_delivery_receipts TO ",
		"GRANT SELECT, UPDATE ON web_analytics_settings TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON web_analytics_goals, web_analytics_annotations TO ",
		"GRANT SELECT, INSERT ON web_analytics_events TO ",
		"GRANT SELECT, INSERT, UPDATE ON automation_flows, automation_signals, automation_runs TO ",
		"GRANT SELECT, INSERT ON automation_versions, automation_steps, automation_replies TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON automation_segment_memberships TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON automation_segment_sweeps TO ",
		"GRANT UPDATE (content_redacted_at) ON messages TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON contacts, contact_lists, contact_subscriptions, contact_exclusions, contact_tokens, contact_rate_limits TO ",
		"GRANT SELECT, INSERT ON contact_events, contact_business_events TO ",
		"GRANT SELECT, INSERT ON contact_import_batches, contact_import_rows TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON contact_segments TO ",
		"GRANT SELECT, UPDATE ON delivery_settings TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON contact_tracking_consent, delivery_sources, delivery_domain TO ",
		"GRANT SELECT, INSERT ON delivery_events, tracking_tokens, tracking_observations TO ",
		"GRANT DELETE ON tracking_tokens TO ",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON campaigns, campaign_recipients, provider_send_rate TO ",
	} {
		if _, err = conn.Exec(ctx, grant+ident(runtime)); err != nil {
			return err
		}
	}
	return nil
}
