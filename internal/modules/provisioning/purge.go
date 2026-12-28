package provisioning

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Purge is an operator-only irreversible action. The caller must independently
// verify the backup and explicitly confirm the workspace ID.
func (w *Worker) Purge(ctx context.Context, id string) error {
	sys, err := w.System.Acquire(ctx)
	if err != nil {
		return err
	}
	defer sys.Release()
	if _, err = sys.Exec(ctx, "SELECT pg_advisory_lock(81492032)"); err != nil {
		return err
	}
	defer func() { _, _ = sys.Exec(context.Background(), "SELECT pg_advisory_unlock(81492032)") }()
	var eligible bool
	var db *string
	if err = sys.QueryRow(ctx, `SELECT state='deleting' AND deletion_after<=now(),database_name
 FROM workspaces WHERE id=$1`, id).Scan(&eligible, &db); err != nil || !eligible {
		return errors.New("workspace not eligible for purge")
	}
	suffix := strings.ReplaceAll(id, "-", "")
	dbName, owner, runtime := "flq_d_"+suffix, "flq_o_"+suffix, "flq_r_"+suffix
	if db != nil && *db != dbName {
		return errors.New("database identity mismatch")
	}
	admin, err := pgx.ConnectConfig(ctx, w.Admin.Copy())
	if err != nil {
		return errors.New("provisioner unavailable")
	}
	defer admin.Close(ctx)
	if w.Admin.Database == dbName {
		return errors.New("invalid maintenance database")
	}
	present := map[string]bool{}
	for _, role := range []string{owner, runtime} {
		var marker *string
		err = admin.QueryRow(ctx, "SELECT shobj_description(oid,'pg_authid') FROM pg_roles WHERE rolname=$1", role).Scan(&marker)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil || marker == nil || *marker != "flenoq-workspace:"+id {
			return errors.New("role identity mismatch")
		}
		present[role] = true
	}
	var actual string
	err = admin.QueryRow(ctx, "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=$1", dbName).Scan(&actual)
	if err == nil {
		if !present[owner] || actual != owner {
			return errors.New("database ownership mismatch")
		}
		if _, err = admin.Exec(ctx, "SET ROLE "+ident(owner)); err != nil {
			return err
		}
		if _, err = admin.Exec(ctx, "DROP DATABASE "+ident(dbName)); err != nil {
			return errors.New("database drop failed; check active connections")
		}
		if _, err = admin.Exec(ctx, "RESET ROLE"); err != nil {
			return err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	for _, role := range []string{runtime, owner} {
		if present[role] {
			if _, err = admin.Exec(ctx, "DROP ROLE "+ident(role)); err != nil {
				return errors.New("role drop failed")
			}
		}
	}
	tx, err := sys.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "UPDATE workspaces SET state='deleted',secret_ref=NULL,database_name=NULL WHERE id=$1", id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM workspace_api_keys WHERE workspace_id=$1", id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO administrative_audit(action,resource_id) VALUES('purge-workspace',$1)", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
