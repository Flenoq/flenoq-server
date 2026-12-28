package marketing

import (
	"context"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
)

type QueryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Eligible must be checked while holding the contact email advisory lock.
func Eligible(ctx context.Context, db QueryRower, v *secrets.Vault, ws, contact, email, list string) (bool, error) {
	var ok bool
	e := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM contacts c JOIN contact_subscriptions s ON s.contact_id=c.id
 WHERE c.id=$1 AND c.email=$2 AND s.list_id=$3 AND s.status='subscribed'
 AND NOT EXISTS(SELECT 1 FROM contact_exclusions x WHERE x.email_hash=ANY($4::bytea[]) AND x.scope IN ('*',$3::text)))`,
		contact, email, list, v.Fingerprints("contact-exclusion:"+ws, email)).Scan(&ok)
	return ok, e
}
