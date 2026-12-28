package campaigns

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrDenied = errors.New("insufficient permission")

type Input struct {
	Variables      map[string]string `json:"variables,omitempty"`
	Variant        string            `json:"variant,omitempty"`
	ID             string            `json:"id,omitempty"`
	Cursor         string            `json:"cursor,omitempty"`
	Definition     Definition        `json:"definition,omitempty"`
	Winner         string            `json:"winner,omitempty"`
	To             string            `json:"to,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}

func Permission(op string) string {
	switch op {
	case "list", "get", "report", "preview":
		return "campaigns:read"
	default:
		return "campaigns:write"
	}
}

// Execute checks every additional data source against the caller's effective grant.
func (s Service) Execute(ctx context.Context, db *pgxpool.Pool, ws, op string, in Input, authorize func(string) bool) (any, error) {
	require := func(p string) error {
		if authorize == nil || !authorize(p) {
			return ErrDenied
		}
		return nil
	}
	switch op {
	case "list", "get", "report", "preview", "create", "update", "schedule", "pause", "resume", "cancel", "finalize", "retry", "test":
	default:
		return nil, ErrInvalid
	}
	if e := require(Permission(op)); e != nil {
		return nil, e
	}
	// Resuming or selecting a winner can release real deliveries too.
	if op == "resume" || op == "finalize" {
		if e := require("messages:send"); e != nil {
			return nil, e
		}
	}
	checkDefinition := func(d Definition) (Snapshot, error) {
		if e := require("contacts:read"); e != nil {
			return Snapshot{}, e
		}
		if e := require("lists:read"); e != nil {
			return Snapshot{}, e
		}
		if e := require("templates:read"); e != nil {
			return Snapshot{}, e
		}
		if e := require("providers:read"); e != nil {
			return Snapshot{}, e
		}
		if d.DataSourceID != "" {
			if e := require("providers:read"); e != nil {
				return Snapshot{}, e
			}
		}
		if d.SegmentID != "" || len(d.ExcludeSegmentIDs) > 0 {
			if e := require("segments:read"); e != nil {
				return Snapshot{}, e
			}
		}
		snap, e := snapshot(ctx, db, d)
		if e != nil {
			return snap, e
		}
		rules := append([]segmentrules.Rule{}, snap.Exclusions...)
		if snap.Rules != nil {
			rules = append(rules, *snap.Rules)
		}
		for _, rule := range rules {
			if _, _, e = segmentrules.Compile(rule); e != nil {
				return snap, ErrInvalid
			}
			for _, p := range segmentrules.RequiredPermissions(rule) {
				if e = require(p); e != nil {
					return snap, e
				}
			}
		}
		return snap, nil
	}
	// Definitions can contain contact-level personalization data.
	if op == "list" || op == "get" || op == "report" {
		if e := require("contacts:read"); e != nil {
			return nil, e
		}
	}
	switch op {
	case "list":
		return s.List(ctx, db, in.Cursor)
	case "get":
		return s.Get(ctx, db, in.ID)
	case "report":
		if e := require("messages:read"); e != nil {
			return nil, e
		}
		return s.Report(ctx, db, in.ID, in.Variant)
	case "create", "update", "preview":
		if op == "update" && in.ID == "" || op == "create" && in.ID != "" {
			return nil, ErrInvalid
		}
		if in.Definition.ProviderID == "" {
			provider, err := messaging.DefaultProviderForPurpose(ctx, db, "marketing")
			if err != nil {
				return nil, ErrInvalid
			}
			in.Definition.ProviderID = provider
		}
		if e := validate(&in.Definition); e != nil {
			return nil, e
		}
		snap, e := checkDefinition(in.Definition)
		if e != nil {
			return nil, e
		}
		if op == "preview" {
			return s.Preview(ctx, db, ws, in.Definition, snap)
		}
		return s.Save(ctx, db, in.ID, in.Definition)
	case "schedule":
		if e := require("messages:send"); e != nil {
			return nil, e
		}
		c, e := s.Get(ctx, db, in.ID)
		if e != nil {
			return nil, e
		}
		snap, e := checkDefinition(c.Definition)
		if e != nil {
			return nil, e
		}
		return nil, s.Schedule(ctx, db, in.ID, c.UpdatedAt, snap, ws)
	case "test":
		if e := require("messages:send"); e != nil {
			return nil, e
		}
		if e := require("contacts:read"); e != nil {
			return nil, e
		}
		if e := require("templates:read"); e != nil {
			return nil, e
		}
		if e := require("providers:read"); e != nil {
			return nil, e
		}
		return s.Test(ctx, db, in.ID, in.To, in.IdempotencyKey, in.Variables)
	case "retry":
		if e := require("messages:send"); e != nil {
			return nil, e
		}
		return nil, s.Retry(ctx, db, in.ID)
	case "finalize":
		return nil, s.Finalize(ctx, db, in.ID, in.Winner)
	default:
		return nil, s.Transition(ctx, db, in.ID, op)
	}
}

func (s Service) Test(ctx context.Context, db *pgxpool.Pool, id, to, key string, overrides ...map[string]string) (map[string]string, error) {
	if !validID(id) || key == "" || len(key) > 150 || strings.ContainsAny(key, "\r\n") || strings.ContainsAny(to, "\r\n") {
		return nil, ErrInvalid
	}
	addr, e := mail.ParseAddress(to)
	if e != nil {
		return nil, ErrInvalid
	}
	to = strings.ToLower(addr.Address)
	tx, e := db.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(context.Background())
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(81492034),pg_advisory_xact_lock_shared(81492033)"); e != nil {
		return nil, e
	}
	c, e := scan(tx.QueryRow(ctx, "SELECT "+columns+" FROM campaigns WHERE id=$1", id))
	if e != nil {
		return nil, e
	}
	d := c.Definition
	vars := map[string]string{}
	for k, v := range d.Variables {
		vars[k] = v
	}
	for k := range d.ProfileFields {
		vars[k] = "sample"
	}
	if len(overrides) > 0 {
		for k, v := range overrides[0] {
			vars[k] = v
		}
	}
	if len(vars) > 100 {
		return nil, ErrInvalid
	}
	for k, v := range vars {
		if len(k) > 100 || len(v) > 8192 {
			return nil, ErrInvalid
		}
	}
	rendered, e := messaging.RenderVersion(ctx, tx, d.TemplateVersionID, vars)
	if e != nil {
		return nil, ErrInvalid
	}
	var held bool
	if e = tx.QueryRow(ctx, "SELECT test_mode FROM workspace_settings WHERE singleton").Scan(&held); e != nil {
		return nil, e
	}
	status := "queued"
	if held {
		status = "held"
	}
	raw, _ := json.Marshal([]string{id, to, rendered.Subject, rendered.HTML, d.ProviderID})
	hash := sha256.Sum256(raw)
	key = "campaign-test:" + id + ":" + key
	var msg, actual string
	var existing []byte
	e = tx.QueryRow(ctx, `INSERT INTO messages(idempotency_key,request_hash,template_version_id,recipient,subject,html,text_body,status,campaign_provider_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(idempotency_key) DO NOTHING RETURNING id,status,request_hash`,
		key, hash[:], d.TemplateVersionID, to, rendered.Subject, rendered.HTML, rendered.Text, status, d.ProviderID).Scan(&msg, &actual, &existing)
	if e == pgx.ErrNoRows {
		e = tx.QueryRow(ctx, "SELECT id,status,request_hash FROM messages WHERE idempotency_key=$1", key).Scan(&msg, &actual, &existing)
	}
	if e != nil {
		return nil, e
	}
	if string(existing) != string(hash[:]) {
		return nil, ErrConflict
	}
	if actual == "queued" {
		if _, e = tx.Exec(ctx, "INSERT INTO delivery_jobs(message_id) VALUES($1) ON CONFLICT DO NOTHING", msg); e != nil {
			return nil, e
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, e
	}
	return map[string]string{"id": msg, "status": actual}, nil
}
