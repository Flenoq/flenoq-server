// Package workspaceops is the explicit allowlist shared by MCP adapters.
package workspaceops

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

type Input struct {
	Operation string            `json:"operation"`
	ID        string            `json:"id,omitempty"`
	ChildID   string            `json:"child_id,omitempty"`
	Body      map[string]any    `json:"body,omitempty"`
	Query     map[string]string `json:"query,omitempty"`
}
type Spec struct {
	Method, Path, Permission string
	Write                    bool
	ID, Child                bool
	Query                    []string
}

var specs = map[string]Spec{
	"diagnostics.messages":     {"GET", "/diagnostics", "messages:read", false, false, false, []string{"type", "status", "resource_id", "since", "until", "limit", "cursor"}},
	"diagnostics.webhooks":     {"GET", "/diagnostics", "webhooks:read", false, false, false, []string{"type", "status", "resource_id", "since", "until", "limit", "cursor"}},
	"providers.ses_reputation": {"POST", "/providers/{id}/ses-reputation/check", "providers:manage", false, true, false, nil},
	"campaign_sources.list":    {"GET", "/campaign-data-sources", "providers:read", false, false, false, nil},
	"campaign_sources.create":  {"POST", "/campaign-data-sources", "providers:manage", true, false, false, nil},
	"campaign_sources.update":  {"PUT", "/campaign-data-sources/{id}", "providers:manage", true, true, false, nil},
	"campaign_sources.delete":  {"DELETE", "/campaign-data-sources/{id}", "providers:manage", true, true, false, nil},
	"web_version.get":          {"GET", "/delivery/web-version", "tracking:read", false, false, false, nil},
	"web_version.set":          {"PUT", "/delivery/web-version", "tracking:manage", true, false, false, nil},
	"metrics.overview":         {"GET", "/metrics/overview", "messages:read", false, false, false, []string{"from", "to"}},
	"turnstile.get":            {"GET", "/integrations/turnstile", "integrations:manage", false, false, false, nil},
	"turnstile.set":            {"PUT", "/integrations/turnstile", "integrations:manage", true, false, false, nil},
	"turnstile.delete":         {"DELETE", "/integrations/turnstile", "integrations:manage", true, false, false, nil},
	"senders.list":             {"GET", "/senders", "providers:read", false, false, false, nil},
	"senders.create":           {"POST", "/senders", "providers:manage", true, false, false, nil},
	"senders.verify":           {"POST", "/senders/{id}/verify", "providers:manage", true, true, false, nil},
	"senders.delete":           {"DELETE", "/senders/{id}", "providers:manage", true, true, false, nil},
	"senders.policy":           {"GET", "/sender-policy", "providers:read", false, false, false, nil},
	"senders.set_policy":       {"PUT", "/sender-policy", "providers:manage", true, false, false, nil},
	"brand.get":                {"GET", "/brand", "providers:read", false, false, false, nil},
	"brand.set":                {"PUT", "/brand", "providers:manage", true, false, false, nil},
	"providers.purposes":       {"GET", "/provider-purposes", "providers:read", false, false, false, nil},
	"providers.transactional":  {"PUT", "/provider-purposes/transactional", "providers:manage", true, false, false, nil},
	"providers.marketing":      {"PUT", "/provider-purposes/marketing", "providers:manage", true, false, false, nil},

	"assets.list":                 {"GET", "/assets", "assets:read", false, false, false, nil},
	"assets.url":                  {"GET", "/assets/{id}/url", "assets:read", false, true, false, nil},
	"assets.move":                 {"PATCH", "/assets/{id}", "assets:write", true, true, false, nil},
	"assets.delete":               {"DELETE", "/assets/{id}", "assets:write", true, true, false, nil},
	"webhooks.list":               {"GET", "/webhooks", "webhooks:read", false, false, false, nil},
	"webhooks.deliveries":         {"GET", "/webhooks/{id}/deliveries", "webhooks:read", false, true, false, nil},
	"webhooks.create":             {"POST", "/webhooks", "webhooks:manage", true, false, false, nil},
	"webhooks.update":             {"PUT", "/webhooks/{id}", "webhooks:manage", true, true, false, nil},
	"webhooks.delete":             {"DELETE", "/webhooks/{id}", "webhooks:manage", true, true, false, nil},
	"webhooks.rotate":             {"POST", "/webhooks/{id}/rotate", "webhooks:manage", true, true, false, nil},
	"automations.list":            {"GET", "/automations", "automations:read", false, false, false, nil},
	"automations.get":             {"GET", "/automations/{id}", "automations:read", false, true, false, nil},
	"automations.run":             {"GET", "/automations/{id}/runs/{child}", "automations:read", false, true, true, nil},
	"automations.runs":            {"GET", "/automations/{id}/runs", "automations:read", false, true, false, nil},
	"automations.reply":           {"POST", "/automations/replies", "automations:reply", true, false, false, nil},
	"automations.create":          {"POST", "/automations", "automations:write", true, false, false, nil},
	"automations.update":          {"PUT", "/automations/{id}", "automations:write", true, true, false, nil},
	"automations.pause":           {"POST", "/automations/{id}/pause", "automations:write", true, true, false, nil},
	"automations.resume":          {"POST", "/automations/{id}/resume", "automations:write", true, true, false, nil},
	"automations.cancel":          {"POST", "/automations/{id}/runs/{child}/cancel", "automations:write", true, true, true, nil},
	"analytics.settings":          {"GET", "/web-analytics/settings", "analytics:read", false, false, false, nil},
	"analytics.report":            {"GET", "/web-analytics/report", "analytics:read", false, false, false, []string{"from", "to", "campaign"}},
	"analytics.annotations":       {"GET", "/web-analytics/annotations", "analytics:read", false, false, false, nil},
	"analytics.configure":         {"PUT", "/web-analytics/settings", "analytics:write", true, false, false, nil},
	"analytics.annotate":          {"POST", "/web-analytics/annotations", "analytics:write", true, false, false, nil},
	"analytics.delete_annotation": {"DELETE", "/web-analytics/annotations/{id}", "analytics:write", true, true, false, nil},
	"analytics.record":            {"POST", "/web-analytics/events", "analytics:write", true, false, false, nil},
	"analytics.identify":          {"POST", "/web-analytics/identify", "analytics:write", true, false, false, nil},
}
var idPattern = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)

func Resolve(in Input, write bool) (Spec, string, error) {
	s, ok := specs[in.Operation]
	if !ok || s.Write != write || s.ID && !idPattern.MatchString(in.ID) || s.Child && !idPattern.MatchString(in.ChildID) {
		return Spec{}, "", errors.New("invalid operation")
	}
	if !s.ID && in.ID != "" || !s.Child && in.ChildID != "" {
		return Spec{}, "", errors.New("invalid id")
	}
	if raw, e := json.Marshal(in.Body); e != nil || len(raw) > 1<<20 {
		return Spec{}, "", errors.New("invalid JSON")
	}
	p := stringsReplace(s.Path, in.ID, in.ChildID)
	q := url.Values{}
	for k, v := range in.Query {
		allowed := false
		for _, a := range s.Query {
			if k == a {
				allowed = true
			}
		}
		if !allowed || len(v) > 128 {
			return Spec{}, "", errors.New("invalid query")
		}
		q.Set(k, v)
	}
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return s, p, nil
}

func stringsReplace(p, id, child string) string {
	return strings.NewReplacer("{id}", id, "{child}", child).Replace(p)
}
