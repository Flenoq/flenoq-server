package provisioning

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Rotate resumes a staged rotation after a crash. Operators must refresh
// application connection pools after success. Run only on an approved workspace.
func (w *Worker) Rotate(ctx context.Context, id string) error {
	sys, err := w.System.Acquire(ctx)
	if err != nil {
		return err
	}
	defer sys.Release()
	if _, err = sys.Exec(ctx, "SELECT pg_advisory_lock(81492032)"); err != nil {
		return err
	}
	defer func() { _, _ = sys.Exec(context.Background(), "SELECT pg_advisory_unlock(81492032)") }()
	var original []byte
	var db string
	if err = sys.QueryRow(ctx, "SELECT secret_ref,database_name FROM workspaces WHERE id=$1 AND state='active'", id).Scan(&original, &db); err != nil {
		return errors.New("workspace not active")
	}
	raw, err := w.Vault.Open(original, "workspace-db:"+id)
	if err != nil {
		return err
	}
	var cred credentials
	if json.Unmarshal(raw, &cred) != nil || cred.Database != db {
		return errors.New("invalid credential record")
	}
	suffix := strings.ReplaceAll(id, "-", "")
	if cred.User != "flq_r_"+suffix || db != "flq_d_"+suffix {
		return errors.New("invalid resource identity")
	}
	var pending []byte
	err = sys.QueryRow(ctx, "SELECT pending_secret FROM workspace_secret_rotations WHERE workspace_id=$1", id).Scan(&pending)
	if errors.Is(err, pgx.ErrNoRows) {
		b := make([]byte, 32)
		if _, err = rand.Read(b); err != nil {
			return err
		}
		cred.Password = base64.RawURLEncoding.EncodeToString(b)
		raw, err = json.Marshal(cred)
		if err != nil {
			return err
		}
		pending, err = w.Vault.Seal(raw, "workspace-db:"+id)
		if err != nil {
			return err
		}
		if _, err = sys.Exec(ctx, "INSERT INTO workspace_secret_rotations(workspace_id,pending_secret) VALUES($1,$2)", id, pending); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		raw, err = w.Vault.Open(pending, "workspace-db:"+id)
		if err != nil || json.Unmarshal(raw, &cred) != nil || cred.Database != db || cred.User != "flq_r_"+suffix {
			return errors.New("invalid pending credential")
		}
	}
	admin, err := pgx.ConnectConfig(ctx, w.Admin.Copy())
	if err != nil {
		return errors.New("provisioner unavailable")
	}
	defer admin.Close(ctx)
	var marker string
	if err = admin.QueryRow(ctx, "SELECT coalesce(shobj_description(oid,'pg_authid'),'') FROM pg_roles WHERE rolname=$1", cred.User).Scan(&marker); err != nil || marker != "flenoq-workspace:"+id {
		return errors.New("role ownership mismatch")
	}
	var literal string
	verifier, e := scramVerifier(cred.Password)
	if e != nil {
		return e
	}
	if err = admin.QueryRow(ctx, "SELECT quote_literal($1::text)", verifier).Scan(&literal); err != nil {
		return errors.New("cannot prepare rotation")
	}
	if _, err = admin.Exec(ctx, "ALTER ROLE "+ident(cred.User)+" PASSWORD "+literal); err != nil {
		return errors.New("role rotation failed")
	}
	cfg := w.Admin.Copy()
	cfg.Database = db
	cfg.User = cred.User
	cfg.Password = cred.Password
	check, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return errors.New("new credential validation failed")
	}
	check.Close(ctx)
	tx, err := sys.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "UPDATE workspaces SET secret_ref=$2 WHERE id=$1", id, pending); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM workspace_secret_rotations WHERE workspace_id=$1", id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO administrative_audit(action,resource_id) VALUES('rotate-credentials',$1)", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
