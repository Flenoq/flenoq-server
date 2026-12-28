package provisioning

import (
	"context"
	"errors"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
)

// MigrateWorkspace blocks new access while migrating. On failure it remains
// migrating; rerun the operator command to resume the idempotent migration.
func (w *Worker) MigrateWorkspace(ctx context.Context, id string) error {
	sys, err := w.System.Acquire(ctx)
	if err != nil {
		return err
	}
	defer sys.Release()
	if _, err = sys.Exec(ctx, "SELECT pg_advisory_lock(81492032)"); err != nil {
		return err
	}
	defer func() { _, _ = sys.Exec(context.Background(), "SELECT pg_advisory_unlock(81492032)") }()
	var db, state string
	if err = sys.QueryRow(ctx, "SELECT database_name,state FROM workspaces WHERE id=$1", id).Scan(&db, &state); err != nil || (state != "active" && state != "migrating") {
		return errors.New("workspace not eligible")
	}
	suffix := strings.ReplaceAll(id, "-", "")
	owner, runtime := "flq_o_"+suffix, "flq_r_"+suffix
	if db != "flq_d_"+suffix {
		return errors.New("database identity mismatch")
	}
	admin, err := pgx.ConnectConfig(ctx, w.Admin.Copy())
	if err != nil {
		return errors.New("provisioner unavailable")
	}
	var actual, marker string
	err = admin.QueryRow(ctx, "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname=$1", db).Scan(&actual)
	if err != nil || actual != owner {
		admin.Close(ctx)
		return errors.New("database ownership mismatch")
	}
	for _, role := range []string{owner, runtime} {
		err = admin.QueryRow(ctx, "SELECT coalesce(shobj_description(oid,'pg_authid'),'') FROM pg_roles WHERE rolname=$1", role).Scan(&marker)
		if err != nil || marker != "flenoq-workspace:"+id {
			admin.Close(ctx)
			return errors.New("role identity mismatch")
		}
	}
	admin.Close(ctx)
	if _, err = sys.Exec(ctx, "UPDATE workspaces SET state='migrating' WHERE id=$1", id); err != nil {
		return err
	}
	cfg := w.Admin.Copy()
	cfg.Database = db
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return errors.New("workspace unavailable")
	}
	defer conn.Close(ctx)
	if _, err = conn.Exec(ctx, "SET ROLE "+ident(owner)); err != nil {
		return err
	}
	if err = database.Migrate(ctx, conn, "workspace"); err != nil {
		return err
	}
	if err = grantRuntime(ctx, conn, runtime); err != nil {
		return err
	}
	tx, err := sys.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "UPDATE workspaces SET state='active' WHERE id=$1", id); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO administrative_audit(action,resource_id) VALUES('migrate-workspace',$1)", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
