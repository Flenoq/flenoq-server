package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

type ContactEnrichment struct {
	ContactID string `json:"contact_id"`
	// Fields maps template variable names to allowlisted contact profile fields.
	Fields map[string]string `json:"fields"`
}

var errEnrichment = errors.New("invalid contact enrichment")

func validEnrichmentField(field string) bool {
	switch field {
	case "email", "first_name", "last_name", "language", "timezone":
		return true
	}
	return false
}

// enrichVariables never modifies the contact or its subscriptions. The caller
// must authorize contacts:read before calling it. Only the addressed contact
// can be used, and copies are explicit; caller-provided variables take priority.
func enrichVariables(ctx context.Context, db QueryRower, in *ContactEnrichment, recipient string, explicit map[string]string) (map[string]string, error) {
	if in == nil {
		return explicit, nil
	}
	if !templateUUID(in.ContactID) || len(in.Fields) == 0 || len(in.Fields) > 100 {
		return nil, errEnrichment
	}
	for key, field := range in.Fields {
		if !variableKey.MatchString(key) || !validEnrichmentField(field) {
			return nil, errEnrichment
		}
	}
	var email string
	var raw []byte
	e := db.QueryRow(ctx, "SELECT email,profile FROM contacts WHERE id=$1::uuid", in.ContactID).Scan(&email, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, errEnrichment
	}
	if e != nil {
		return nil, e
	}
	if !strings.EqualFold(email, recipient) {
		return nil, errEnrichment
	}
	var profile map[string]any
	if json.Unmarshal(raw, &profile) != nil {
		return nil, errEnrichment
	}
	vars := make(map[string]string, len(explicit)+len(in.Fields))
	for k, v := range explicit {
		vars[k] = v
	}
	for key, field := range in.Fields {
		if _, ok := vars[key]; ok {
			continue
		}
		var value any
		switch {
		case field == "email":
			value = email
		default:
			value = profile[field]
		}
		text, ok := value.(string)
		if !ok || len(text) > 8192 {
			return nil, errEnrichment
		}
		vars[key] = text
	}
	total := 0
	for k, v := range vars {
		total += len(k) + len(v)
	}
	if len(vars) > 100 || total > 64<<10 {
		return nil, errEnrichment
	}
	return vars, nil
}
