package tenancy

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SetQuota is for the trusted operator CLI, never a tenant HTTP endpoint.
func SetQuota(ctx context.Context, db *pgxpool.Pool, tenant string, limit *int) error {
	if limit != nil && *limit < 0 {
		return errors.New("invalid quota")
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	tag, err := tx.Exec(ctx, "UPDATE tenants SET workspace_limit=$2 WHERE id=$1", tenant, limit)
	if err != nil || tag.RowsAffected() != 1 {
		return errors.New("tenant not found")
	}
	if _, err = tx.Exec(ctx, "INSERT INTO administrative_audit(action,resource_id) VALUES('set-workspace-quota',$1)", tenant); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
