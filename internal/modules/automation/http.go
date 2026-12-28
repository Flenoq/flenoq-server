package automation

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	Access *workspaceaccess.Service
	Vault  *secrets.Vault
	// EnqueueWebhook must enqueue only; network requests happen outside the transaction.
	EnqueueWebhook func(context.Context, pgx.Tx, string, string, string) error
}

func (s *Service) route(permission string, mutate bool, fn func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
		if !uuidPattern.MatchString(tenant) || !uuidPattern.MatchString(ws) {
			http.NotFound(w, r)
			return
		}
		for _, k := range []string{"flow", "run"} {
			if v := r.PathValue(k); v != "" && !uuidPattern.MatchString(v) {
				http.NotFound(w, r)
				return
			}
		}
		db, release, e := s.Access.Acquire(r, tenant, ws, permission, mutate)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, ws)
	}
}
func output(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func failure(w http.ResponseWriter) { http.Error(w, "operation failed", 500) }
func read(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}
func (s *Service) Register(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}/automations"
	m.HandleFunc("POST "+p+"/replies", s.route("automations:reply", true, s.reply))
	m.HandleFunc("GET "+p, s.route("automations:read", false, s.list))
	m.HandleFunc("POST "+p, s.route("automations:write", true, s.save))
	m.HandleFunc("GET "+p+"/{flow}", s.route("automations:read", false, s.get))
	m.HandleFunc("PUT "+p+"/{flow}", s.route("automations:write", true, s.save))
	m.HandleFunc("POST "+p+"/{flow}/pause", s.route("automations:write", true, s.pause))
	m.HandleFunc("POST "+p+"/{flow}/resume", s.route("automations:write", true, s.resume))
	m.HandleFunc("GET "+p+"/{flow}/runs", s.route("automations:read", false, s.runs))
	m.HandleFunc("GET "+p+"/{flow}/runs/{run}", s.route("automations:read", false, s.run))
	m.HandleFunc("POST "+p+"/{flow}/runs/{run}/cancel", s.route("automations:write", true, s.cancel))
}
func (s *Service) authorizeDefinition(w http.ResponseWriter, r *http.Request, ws string, d Definition, snapshot *segmentrules.Rule) bool {
	permissions, e := validate(&d)
	if e != nil {
		http.Error(w, "invalid definition", 400)
		return false
	}
	if s.EnqueueWebhook == nil {
		for _, n := range d.Nodes {
			if n.Type == "webhook" {
				http.Error(w, "webhooks unavailable", 400)
				return false
			}
		}
	}
	tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
	if d.Trigger.Kind == "segment" {
		if snapshot == nil {
			http.Error(w, "segment snapshot required; save a new version", 409)
			return false
		}
		if _, _, e = segmentrules.Compile(*snapshot); e != nil {
			http.Error(w, "invalid segment", 400)
			return false
		}
		permissions = append(permissions, segmentrules.RequiredPermissions(*snapshot)...)
	}
	for _, p := range permissions {
		if s.Access.Authorize(r, tenant, ws, p, false) != nil {
			http.Error(w, "forbidden", 403)
			return false
		}
	}
	return true
}
func (s *Service) save(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var d Definition
	if !read(w, r, &d) {
		return
	}
	var snapshot *segmentrules.Rule
	// Read once, authorize that exact rule, and persist the same bytes as part
	// of the immutable version. A later segment edit cannot change this flow.
	if d.Trigger.Kind == "segment" {
		if _, e := validate(&d); e != nil {
			http.Error(w, "invalid definition", 400)
			return
		}
		var raw []byte
		if e := db.QueryRow(r.Context(), "SELECT rules FROM contact_segments WHERE id=$1::uuid", d.Trigger.Name).Scan(&raw); e != nil {
			http.Error(w, "segment not found", 400)
			return
		}
		var rule segmentrules.Rule
		if json.Unmarshal(raw, &rule) != nil {
			failure(w)
			return
		}
		snapshot = &rule
	}
	if !s.authorizeDefinition(w, r, r.PathValue("workspace"), d, snapshot) {
		return
	}
	tx, e := db.Begin(r.Context())
	if e != nil {
		failure(w)
		return
	}
	defer tx.Rollback(context.Background())
	// Validate references in the same workspace before enabling the flow.
	for _, n := range d.Nodes {
		var ok bool
		switch n.Type {
		case "send":
			e = tx.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM template_versions WHERE id=$1::uuid) AND EXISTS(SELECT 1 FROM contact_lists WHERE id=$2::uuid)", n.TemplateVersion, n.List).Scan(&ok)
		case "list":
			e = tx.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM contact_lists WHERE id=$1::uuid)", n.List).Scan(&ok)
		case "webhook":
			ok = true // Callback must validate the endpoint at enqueue time.
		default:
			continue
		}
		if e != nil {
			failure(w)
			return
		}
		if !ok {
			http.Error(w, "reference not found", 400)
			return
		}
	}
	id, version := r.PathValue("flow"), 1
	if id == "" {
		e = tx.QueryRow(r.Context(), "INSERT INTO automation_flows(name,state) VALUES($1,'paused') RETURNING id", d.Name).Scan(&id)
	} else {
		e = tx.QueryRow(r.Context(), "SELECT current_version FROM automation_flows WHERE id=$1::uuid FOR UPDATE", id).Scan(&version)
		if e == pgx.ErrNoRows {
			http.NotFound(w, r)
			return
		}
		if e == nil {
			version++
			_, e = tx.Exec(r.Context(), "UPDATE automation_flows SET name=$2,current_version=$3,updated_at=now() WHERE id=$1::uuid", id, d.Name, version)
		}
	}
	if e != nil {
		failure(w)
		return
	}
	raw, e := json.Marshal(d)
	if e != nil {
		failure(w)
		return
	}
	var snapshotJSON []byte
	if snapshot != nil {
		snapshotJSON, e = json.Marshal(snapshot)
		if e != nil {
			failure(w)
			return
		}
	}
	_, e = tx.Exec(r.Context(), "INSERT INTO automation_versions(flow_id,version,definition,trigger_rule) VALUES($1::uuid,$2,$3,$4::jsonb)", id, version, raw, snapshotJSON)
	if e != nil {
		failure(w)
		return
	}
	if e = resetSweep(r.Context(), tx, id, version, d.Trigger.Kind == "segment"); e != nil {
		failure(w)
		return
	}
	if tx.Commit(r.Context()) != nil {
		failure(w)
		return
	}
	output(w, map[string]any{"id": id, "version": version})
}

type flow struct {
	ID         string     `json:"id"`
	State      string     `json:"state"`
	Version    int        `json:"version"`
	Definition Definition `json:"definition"`
	snapshot   *segmentrules.Rule
}

func scanFlow(row pgx.Row) (flow, error) {
	var f flow
	var raw, rule []byte
	e := row.Scan(&f.ID, &f.State, &f.Version, &raw, &rule)
	if e == nil {
		e = json.Unmarshal(raw, &f.Definition)
	}
	if e == nil && len(rule) > 0 {
		f.snapshot = &segmentrules.Rule{}
		e = json.Unmarshal(rule, f.snapshot)
	}
	return f, e
}

const flowSelect = "SELECT f.id,f.state,f.current_version,v.definition,v.trigger_rule FROM automation_flows f JOIN automation_versions v ON v.flow_id=f.id AND v.version=f.current_version "

func (s *Service) list(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	after := r.URL.Query().Get("cursor")
	if after == "" {
		after = "00000000-0000-0000-0000-000000000000"
	}
	if !uuidPattern.MatchString(after) {
		http.Error(w, "invalid cursor", 400)
		return
	}
	rows, e := db.Query(r.Context(), flowSelect+"WHERE f.id>$1::uuid ORDER BY f.id LIMIT 101", after)
	if e != nil {
		failure(w)
		return
	}
	defer rows.Close()
	items := []flow{}
	for rows.Next() {
		f, e := scanFlow(rows)
		if e != nil {
			failure(w)
			return
		}
		items = append(items, f)
	}
	if rows.Err() != nil {
		failure(w)
		return
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		next = items[99].ID
	}
	output(w, map[string]any{"items": items, "next_cursor": next})
}
func (s *Service) get(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	f, e := scanFlow(db.QueryRow(r.Context(), flowSelect+"WHERE f.id=$1::uuid", r.PathValue("flow")))
	if e == pgx.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if e != nil {
		failure(w)
		return
	}
	output(w, f)
}
func (s *Service) state(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, state string) {
	tag, e := db.Exec(r.Context(), "UPDATE automation_flows SET state=$2,updated_at=now() WHERE id=$1::uuid", r.PathValue("flow"), state)
	if e != nil {
		failure(w)
		return
	}
	if tag.RowsAffected() == 0 {
		http.NotFound(w, r)
		return
	}
	output(w, map[string]string{"state": state})
}
func (s *Service) pause(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	s.state(w, r, db, "paused")
}
func (s *Service) resume(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	f, e := scanFlow(db.QueryRow(r.Context(), flowSelect+"WHERE f.id=$1::uuid", r.PathValue("flow")))
	if e == pgx.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if e != nil {
		failure(w)
		return
	}
	if !s.authorizeDefinition(w, r, ws, f.Definition, f.snapshot) {
		return
	}
	tx, e := db.Begin(r.Context())
	if e != nil {
		failure(w)
		return
	}
	defer tx.Rollback(context.Background())
	var version int
	var state string
	e = tx.QueryRow(r.Context(), "SELECT current_version,state FROM automation_flows WHERE id=$1::uuid FOR UPDATE", f.ID).Scan(&version, &state)
	if e != nil {
		failure(w)
		return
	}
	if version != f.Version {
		http.Error(w, "version changed", 409)
		return
	}
	if state == "paused" {
		if e = resetSweep(r.Context(), tx, f.ID, version, f.Definition.Trigger.Kind == "segment"); e != nil {
			failure(w)
			return
		}
		_, e = tx.Exec(r.Context(), "UPDATE automation_flows SET state='active',updated_at=now() WHERE id=$1", f.ID)
		if e != nil {
			failure(w)
			return
		}
	}
	if tx.Commit(r.Context()) != nil {
		failure(w)
		return
	}
	output(w, map[string]string{"state": "active"})
}
func (s *Service) runs(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if s.Access.Authorize(r, r.PathValue("tenant"), ws, "contacts:read", false) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	rows, e := db.Query(r.Context(), `SELECT id,version,contact_id,node,state,attempts,created_at,updated_at FROM automation_runs WHERE flow_id=$1::uuid ORDER BY created_at DESC,id DESC LIMIT 100`, r.PathValue("flow"))
	if e != nil {
		failure(w)
		return
	}
	defer rows.Close()
	type run struct {
		ID       string `json:"id"`
		Version  int    `json:"version"`
		Contact  string `json:"contact_id"`
		Node     string `json:"node"`
		State    string `json:"state"`
		Attempts int    `json:"attempts"`
		Created  any    `json:"created_at"`
		Updated  any    `json:"updated_at"`
	}
	items := []run{}
	for rows.Next() {
		var v run
		if rows.Scan(&v.ID, &v.Version, &v.Contact, &v.Node, &v.State, &v.Attempts, &v.Created, &v.Updated) != nil {
			failure(w)
			return
		}
		items = append(items, v)
	}
	if rows.Err() != nil {
		failure(w)
		return
	}
	output(w, items)
}
func (s *Service) cancel(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	tag, e := db.Exec(r.Context(), "UPDATE automation_runs SET state='cancelled',updated_at=now() WHERE id=$1::uuid AND flow_id=$2::uuid AND state IN ('ready','waiting')", r.PathValue("run"), r.PathValue("flow"))
	if e != nil {
		failure(w)
		return
	}
	if tag.RowsAffected() == 0 {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(204)
}

func (s *Service) run(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if s.Access.Authorize(r, r.PathValue("tenant"), ws, "contacts:read", false) != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	var id, contact, node, state string
	var version, attempts int
	e := db.QueryRow(r.Context(), `SELECT id,contact_id,node,state,version,attempts FROM automation_runs
 WHERE flow_id=$1::uuid AND id=$2::uuid`, r.PathValue("flow"), r.PathValue("run")).Scan(&id, &contact, &node, &state, &version, &attempts)
	if e == pgx.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if e != nil {
		failure(w)
		return
	}
	rows, e := db.Query(r.Context(), `SELECT node,result,message_id::text,created_at FROM automation_steps
 WHERE run_id=$1::uuid ORDER BY created_at,node`, id)
	if e != nil {
		failure(w)
		return
	}
	defer rows.Close()
	type step struct {
		Node    string  `json:"node"`
		Result  string  `json:"result"`
		Message *string `json:"message_id"`
		Created any     `json:"created_at"`
	}
	steps := []step{}
	for rows.Next() {
		var v step
		if rows.Scan(&v.Node, &v.Result, &v.Message, &v.Created) != nil {
			failure(w)
			return
		}
		steps = append(steps, v)
	}
	if rows.Err() != nil {
		failure(w)
		return
	}
	output(w, map[string]any{"id": id, "contact_id": contact, "node": node, "state": state, "version": version, "attempts": attempts, "steps": steps})
}

// reply accepts metadata only from an explicitly authorized integration. Such an
// integration must verify the provider's signature and classify auto/bounce
// before calling this endpoint; no incoming message body is stored.
func (s *Service) reply(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in struct {
		Message  string `json:"message_id"`
		External string `json:"external_id"`
		Kind     string `json:"kind"`
	}
	if !read(w, r, &in) {
		return
	}
	if !uuidPattern.MatchString(in.Message) || len(in.External) == 0 || len(in.External) > 128 ||
		(in.Kind != "human" && in.Kind != "auto" && in.Kind != "bounce") {
		http.Error(w, "invalid reply", 400)
		return
	}
	tx, e := db.Begin(r.Context())
	if e != nil {
		failure(w)
		return
	}
	defer tx.Rollback(context.Background())
	var run string
	var raw []byte
	e = tx.QueryRow(r.Context(), `SELECT r.id,v.definition FROM automation_steps s
 JOIN automation_runs r ON r.id=s.run_id JOIN automation_versions v ON v.flow_id=r.flow_id AND v.version=r.version
 WHERE s.message_id=$1::uuid FOR UPDATE OF r`, in.Message).Scan(&run, &raw)
	if e == pgx.ErrNoRows {
		http.NotFound(w, r)
		return
	}
	if e != nil {
		failure(w)
		return
	}
	var inserted string
	e = tx.QueryRow(r.Context(), `INSERT INTO automation_replies(external_id,message_id,kind) VALUES($1,$2::uuid,$3)
 ON CONFLICT(external_id) DO NOTHING RETURNING external_id`, in.External, in.Message, in.Kind).Scan(&inserted)
	if e == pgx.ErrNoRows {
		var msg, kind string
		e = tx.QueryRow(r.Context(), "SELECT message_id::text,kind FROM automation_replies WHERE external_id=$1", in.External).Scan(&msg, &kind)
		if e != nil {
			failure(w)
			return
		}
		if msg != in.Message || kind != in.Kind {
			http.Error(w, "reply conflict", 409)
			return
		}
	} else if e != nil {
		failure(w)
		return
	}
	var d Definition
	if json.Unmarshal(raw, &d) != nil {
		failure(w)
		return
	}
	if in.Kind == "human" && d.ExitOnReply {
		_, e = tx.Exec(r.Context(), "UPDATE automation_runs SET state='cancelled',error='replied',updated_at=now() WHERE id=$1 AND state IN ('ready','waiting')", run)
		if e != nil {
			failure(w)
			return
		}
	}
	if tx.Commit(r.Context()) != nil {
		failure(w)
		return
	}
	w.WriteHeader(204)
}
