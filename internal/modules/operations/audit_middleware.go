package operations

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
)

var auditUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type auditWriter struct {
	http.ResponseWriter
	status int
}

func (w *auditWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *auditWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(p)
}
func (w *auditWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// AuditMiddleware records successful workspace mutations after the handler has
// committed. This is best effort, not a transactional guarantee. It records
// route patterns only, never raw URLs, query strings, bodies or credentials.
func AuditMiddleware(access *workspaceaccess.Service, next http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "POST", "PUT", "PATCH", "DELETE":
		default:
			next.ServeHTTP(w, r)
			return
		}
		aw := &auditWriter{ResponseWriter: w}
		next.ServeHTTP(aw, r)
		if aw.status == 0 {
			aw.status = 200
		}
		tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
		if aw.status < 200 || aw.status >= 300 || !auditUUID.MatchString(tenant) || !auditUUID.MatchString(ws) || r.Pattern == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
		defer cancel()
		rr := r.WithContext(ctx)
		var actor, kind string
		auth := r.Header.Get("Authorization")
		if delegated, ok := workspaceaccess.DelegatedActor(ctx, tenant, ws); ok {
			actor, kind = delegated, "oauth-user"
		} else if strings.HasPrefix(auth, "Bearer ") {
			hash := sha256.Sum256([]byte(strings.TrimPrefix(auth, "Bearer ")))
			err := access.System.QueryRow(ctx, `SELECT id FROM workspace_api_keys WHERE tenant_id=$1 AND workspace_id=$2 AND secret_hash=$3`, tenant, ws, hash[:]).Scan(&actor)
			kind = "api-key"
			if err != nil {
				err = access.System.QueryRow(ctx, `SELECT g.user_id FROM mcp_oauth_tokens t JOIN mcp_oauth_grants g ON g.id=t.grant_id
     WHERE t.access_hash=$1 AND g.tenant_id=$2 AND g.workspace_id=$3 AND g.resource=$4`, hash[:], tenant, ws, access.CLIResource).Scan(&actor)
				kind = "oauth-user"
			}
			if err != nil {
				log.Warn("workspace mutation audit actor unavailable")
				return
			}
		} else {
			var err error
			actor, err = access.Identity.User(rr, false)
			if err != nil {
				log.Warn("workspace mutation audit actor unavailable")
				return
			}
			kind = "user"
		}
		var resourceID any
		for _, key := range []string{"message", "template", "provider", "contact", "campaign", "segment", "key", "job", "asset", "flow"} {
			if v := r.PathValue(key); auditUUID.MatchString(v) {
				resourceID = v
				break
			}
		}
		db, release, err := access.AcquireVerified(ctx, tenant, ws)
		if err != nil {
			log.Warn("workspace mutation audit database unavailable")
			return
		}
		defer release()
		_, err = db.Exec(ctx, `INSERT INTO workspace_audit(actor_id,action,actor_kind,resource,resource_id)
    VALUES($1,$2,$3,$4,$5)`, actor, r.Pattern, kind, r.Pattern, resourceID)
		if err != nil {
			log.Warn("workspace mutation audit write failed")
		}
	})
}
