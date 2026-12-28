package provisioning

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Rewrap re-encrypts stored workspace secrets with the active key. Retain
// old keys until every process has switched and pending OIDC flows have expired.
func (w *Worker) Rewrap(ctx context.Context) error {
	sys, err := w.System.Acquire(ctx)
	if err != nil {
		return err
	}
	defer sys.Release()
	if _, err = sys.Exec(ctx, "SELECT pg_advisory_lock(81492032)"); err != nil {
		return err
	}
	defer func() { _, _ = sys.Exec(context.Background(), "SELECT pg_advisory_unlock(81492032)") }()
	var pending int
	if err = sys.QueryRow(ctx, "SELECT count(*) FROM workspace_secret_rotations").Scan(&pending); err != nil || pending != 0 {
		return errors.New("finish credential rotations first")
	}
	rows, err := sys.Query(ctx, "SELECT id,secret_ref FROM workspaces WHERE secret_ref IS NOT NULL")
	if err != nil {
		return err
	}
	type record struct {
		id   string
		blob []byte
	}
	var records []record
	for rows.Next() {
		var r record
		if err = rows.Scan(&r.id, &r.blob); err != nil {
			rows.Close()
			return err
		}
		records = append(records, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	// MFA secrets are long-lived system secrets. OIDC flows are short-lived;
	// retain old keys until those flows and issued web identity tokens expire.
	mfaRows, err := sys.Query(ctx, "SELECT user_id,secret_sealed FROM local_mfa")
	if err != nil {
		return err
	}
	var mfa []record
	for mfaRows.Next() {
		var r record
		if err = mfaRows.Scan(&r.id, &r.blob); err != nil {
			mfaRows.Close()
			return err
		}
		mfa = append(mfa, r)
	}
	err = mfaRows.Err()
	mfaRows.Close()
	if err != nil {
		return err
	}
	for _, r := range mfa {
		scope := "local-mfa:" + r.id
		plain, e := w.Vault.Open(r.blob, scope)
		if e != nil {
			return e
		}
		sealed, e := w.Vault.Seal(plain, scope)
		if e != nil {
			return e
		}
		tag, e := sys.Exec(ctx, "UPDATE local_mfa SET secret_sealed=$1 WHERE user_id=$2 AND secret_sealed=$3", sealed, r.id, r.blob)
		if e != nil || tag.RowsAffected() != 1 {
			return errors.New("MFA changed during rewrap")
		}
	}
	mailRows, err := sys.Query(ctx, "SELECT id,payload_sealed FROM system_mail_jobs WHERE state IN ('pending','sending')")
	if err != nil {
		return err
	}
	var mails []record
	for mailRows.Next() {
		var r record
		if err = mailRows.Scan(&r.id, &r.blob); err != nil {
			mailRows.Close()
			return err
		}
		mails = append(mails, r)
	}
	err = mailRows.Err()
	mailRows.Close()
	if err != nil {
		return err
	}
	for _, r := range mails {
		scope := "system-mail:" + r.id
		plain, e := w.Vault.Open(r.blob, scope)
		if e != nil {
			return e
		}
		sealed, e := w.Vault.Seal(plain, scope)
		if e != nil {
			return e
		}
		tag, e := sys.Exec(ctx, "UPDATE system_mail_jobs SET payload_sealed=$1 WHERE id=$2 AND payload_sealed=$3", sealed, r.id, r.blob)
		if e != nil || tag.RowsAffected() != 1 {
			return errors.New("system mail changed during rewrap")
		}
	}
	var bootstrap []byte
	err = sys.QueryRow(ctx, "SELECT token_sealed FROM installation_bootstrap WHERE singleton AND consumed_at IS NULL").Scan(&bootstrap)
	if err == nil {
		plain, e := w.Vault.Open(bootstrap, "installation-bootstrap")
		if e != nil {
			return e
		}
		sealed, e := w.Vault.Seal(plain, "installation-bootstrap")
		if e != nil {
			return e
		}
		tag, e := sys.Exec(ctx, "UPDATE installation_bootstrap SET token_sealed=$1 WHERE singleton AND token_sealed=$2 AND consumed_at IS NULL", sealed, bootstrap)
		if e != nil || tag.RowsAffected() != 1 {
			return errors.New("bootstrap changed during rewrap")
		}
	} else if err != pgx.ErrNoRows {
		return err
	}
	for _, r := range records {
		scope := "workspace-db:" + r.id
		raw, err := w.Vault.Open(r.blob, scope)
		if err != nil {
			return err
		}
		var c credentials
		if json.Unmarshal(raw, &c) != nil || c.Database == "" || c.User == "" {
			return errors.New("invalid credential record")
		}
		cfg := w.Admin.Copy()
		cfg.Database = c.Database
		cfg.User = c.User
		cfg.Password = c.Password
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return errors.New("workspace unavailable for rewrap")
		}
		providerRows, e := conn.Query(ctx, "SELECT id,secret FROM smtp_providers")
		if e != nil {
			conn.Close(ctx)
			return e
		}
		type providerRecord struct {
			id     string
			secret []byte
		}
		var providers []providerRecord
		for providerRows.Next() {
			var p providerRecord
			if e = providerRows.Scan(&p.id, &p.secret); e != nil {
				providerRows.Close()
				conn.Close(ctx)
				return e
			}
			providers = append(providers, p)
		}
		e = providerRows.Err()
		providerRows.Close()
		if e != nil {
			conn.Close(ctx)
			return e
		}
		for _, p := range providers {
			plain, e := w.Vault.Open(p.secret, "smtp:"+r.id)
			if e != nil {
				conn.Close(ctx)
				return e
			}
			sealed, e := w.Vault.Seal(plain, "smtp:"+r.id)
			if e != nil {
				conn.Close(ctx)
				return e
			}
			tag, e := conn.Exec(ctx, "UPDATE smtp_providers SET secret=$1 WHERE id=$2 AND secret=$3", sealed, p.id, p.secret)
			if e != nil || tag.RowsAffected() != 1 {
				conn.Close(ctx)
				return errors.New("provider changed during rewrap")
			}
		}
		// These tables use different authenticated scopes; use compare-and-swap
		// so concurrent secret rotation cannot overwrite a newer value.
		for _, spec := range []struct{ selectSQL, updateSQL, prefix string }{
			{"SELECT provider_id,verification_key FROM native_delivery_sources", "UPDATE native_delivery_sources SET verification_key=$1 WHERE provider_id=$2 AND verification_key=$3", "native-events:" + r.id + ":"},
			{"SELECT id,secret FROM webhook_endpoints", "UPDATE webhook_endpoints SET secret=$1 WHERE id=$2 AND secret=$3", "webhook:" + r.id + ":"},
			{"SELECT id,bearer_secret FROM campaign_data_sources WHERE bearer_secret IS NOT NULL", "UPDATE campaign_data_sources SET bearer_secret=$1 WHERE id=$2 AND bearer_secret=$3", "campaign-source:" + r.id + ":"},
			{"SELECT campaign_id,sealed_values FROM campaign_data_snapshots", "UPDATE campaign_data_snapshots SET sealed_values=$1 WHERE campaign_id=$2 AND sealed_values=$3", "campaign-snapshot:" + r.id + ":"},
		} {
			rs, e := conn.Query(ctx, spec.selectSQL)
			if e != nil {
				conn.Close(ctx)
				return e
			}
			var entries []record
			for rs.Next() {
				var v record
				if e = rs.Scan(&v.id, &v.blob); e != nil {
					rs.Close()
					conn.Close(ctx)
					return e
				}
				entries = append(entries, v)
			}
			e = rs.Err()
			rs.Close()
			if e != nil {
				conn.Close(ctx)
				return e
			}
			for _, v := range entries {
				scope := spec.prefix + v.id
				plain, e := w.Vault.Open(v.blob, scope)
				if e != nil {
					conn.Close(ctx)
					return e
				}
				sealed, e := w.Vault.Seal(plain, scope)
				if e != nil {
					conn.Close(ctx)
					return e
				}
				tag, e := conn.Exec(ctx, spec.updateSQL, sealed, v.id, v.blob)
				if e != nil || tag.RowsAffected() != 1 {
					conn.Close(ctx)
					return errors.New("workspace secret changed during rewrap")
				}
			}
		}
		var turnstile []byte
		e = conn.QueryRow(ctx, "SELECT secret FROM turnstile_settings WHERE singleton").Scan(&turnstile)
		if e == nil {
			scope := "turnstile:" + r.id
			plain, e := w.Vault.Open(turnstile, scope)
			if e != nil {
				conn.Close(ctx)
				return e
			}
			sealed, e := w.Vault.Seal(plain, scope)
			if e != nil {
				conn.Close(ctx)
				return e
			}
			tag, e := conn.Exec(ctx, "UPDATE turnstile_settings SET secret=$1 WHERE singleton AND secret=$2", sealed, turnstile)
			if e != nil || tag.RowsAffected() != 1 {
				conn.Close(ctx)
				return errors.New("turnstile changed during rewrap")
			}
		} else if e != pgx.ErrNoRows {
			conn.Close(ctx)
			return e
		}
		conn.Close(ctx)
		sealed, err := w.Vault.Seal(raw, scope)
		if err != nil {
			return err
		}
		tag, err := sys.Exec(ctx, "UPDATE workspaces SET secret_ref=$1 WHERE id=$2 AND secret_ref=$3", sealed, r.id, r.blob)
		if err != nil || tag.RowsAffected() != 1 {
			return errors.New("workspace changed during rewrap")
		}
	}
	return nil
}
