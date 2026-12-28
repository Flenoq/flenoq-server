package mcpremote

import (
	"context"
	"log/slog"
	"reflect"
	"regexp"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/jackc/pgx/v5/pgxpool"
)

var auditResourceUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Only direct service calls use this list. HTTP-dispatched operations already
// pass through operations.AuditMiddleware and must not be recorded here.
var directMutations = map[string]map[string]bool{
	"blocks":        {"put": true},
	"notifications": {"put": true},
	"campaigns":     {"create": true, "update": true, "pause": true, "cancel": true, "finalize": true, "schedule": true, "resume": true, "retry": true, "test": true},
	"contacts":      {"upsert": true, "save-list": true, "subscribe": true},
	"templates":     {"create": true, "update": true},
	"providers":     {"add": true, "update": true, "delete": true, "set_default": true},
	"segments":      {"segment-create": true, "segment-update": true, "segment-delete": true, "event-create": true},
	"delivery":      {"set-settings": true, "set-domain": true, "verify-domain": true, "delete-domain": true, "consent": true, "set-ses": true, "delete-ses": true},
}

// auditDirect records successful direct MCP mutations after commit. Failure is
// best effort, matching the HTTP audit middleware. No tool arguments are logged.
func auditDirect(ctx context.Context, db *pgxpool.Pool, p mcpauth.Principal, area, op, id string, result ...any) {
	if !directMutations[area][op] {
		return
	}
	if len(result) > 0 && (op == "create" || op == "add" || op == "upsert" || op == "save-list" || op == "segment-create") {
		if created := resultID(result[0]); created != "" {
			id = created
		}
	}
	var resourceID any
	if auditResourceUUID.MatchString(id) {
		resourceID = id
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, err := db.Exec(ctx, `INSERT INTO workspace_audit(actor_id,action,actor_kind,resource,resource_id)
	 VALUES($1,$2,'oauth-user',$3,$4)`, p.User, "mcp-"+area+"-"+op, "mcp/"+area, resourceID)
	if err != nil {
		slog.Warn("MCP workspace mutation audit write failed")
	}
}

// Inspect only the typed ID field; never serialize or store the tool response.
func resultID(result any) string {
	v := reflect.ValueOf(result)
	if v.Kind() == reflect.Pointer && !v.IsNil() {
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Struct:
		id := v.FieldByName("ID")
		if id.IsValid() && id.Kind() == reflect.String {
			return id.String()
		}
	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String {
			id := v.MapIndex(reflect.ValueOf("id").Convert(v.Type().Key()))
			if id.IsValid() && id.Kind() == reflect.Interface && !id.IsNil() {
				id = id.Elem()
			}
			if id.IsValid() && id.Kind() == reflect.String {
				return id.String()
			}
		}
	}
	return ""
}
