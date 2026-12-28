package segmentrules

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

var ErrInvalid = errors.New("invalid input")
var ErrMissing = errors.New("not found")
var keyPattern = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var namePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.:-]{0,127}$`)
var currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)

type Rule struct {
	Op         string `json:"op"`
	Rules      []Rule `json:"rules,omitempty"`
	Field      string `json:"field,omitempty"`
	Value      any    `json:"value,omitempty"`
	ListID     string `json:"list_id,omitempty"`
	Event      string `json:"event,omitempty"`
	WithinDays int    `json:"within_days,omitempty"`
	Currency   string `json:"currency,omitempty"`
}
type compiler struct {
	args  []any
	nodes int
}

func (c *compiler) bind(v any) string {
	c.args = append(c.args, v)
	return fmt.Sprintf("$%d", len(c.args))
}

// Compile produces SQL against contacts aliased c; all user values are parameters.
func Compile(r Rule) (string, []any, error) {
	c := compiler{}
	sql, e := c.rule(r, 0)
	return sql, c.args, e
}
func number(v any) (float64, bool) {
	n, ok := v.(float64)
	return n, ok && !math.IsNaN(n) && !math.IsInf(n, 0)
}
func (c *compiler) rule(r Rule, depth int) (string, error) {
	c.nodes++
	if depth > 4 || c.nodes > 50 || r.WithinDays < 0 || r.WithinDays > 36500 {
		return "", ErrInvalid
	}
	if r.Op == "and" || r.Op == "or" {
		if len(r.Rules) == 0 || r.Field != "" || r.Value != nil || r.ListID != "" || r.Event != "" || r.WithinDays != 0 || r.Currency != "" {
			return "", ErrInvalid
		}
		parts := []string{}
		for _, child := range r.Rules {
			s, e := c.rule(child, depth+1)
			if e != nil {
				return "", e
			}
			parts = append(parts, s)
		}
		return "(" + strings.Join(parts, " "+strings.ToUpper(r.Op)+" ") + ")", nil
	}
	if len(r.Rules) > 0 {
		return "", ErrInvalid
	}
	if r.Field == "created_at" || r.Field == "updated_at" || r.Field == "last_activity" {
		if r.ListID != "" || r.Event != "" || r.Currency != "" {
			return "", ErrInvalid
		}
		expr := "c." + r.Field
		if r.Field == "last_activity" {
			expr = "(SELECT max(e.occurred_at) FROM contact_business_events e WHERE e.contact_id=c.id AND e.occurred_at<=now())"
		}
		if r.Op == "exists" || r.Op == "not_exists" {
			if r.Value != nil || r.WithinDays != 0 {
				return "", ErrInvalid
			}
			if r.Op == "exists" {
				return "(" + expr + " IS NOT NULL)", nil
			}
			return "(" + expr + " IS NULL)", nil
		}
		if r.Op != "gte" && r.Op != "lte" {
			return "", ErrInvalid
		}
		op := ">="
		if r.Op == "lte" {
			op = "<="
		}
		if r.WithinDays > 0 {
			if r.Op != "gte" || r.Value != nil {
				return "", ErrInvalid
			}
			return "(" + expr + " >= now()-(" + c.bind(r.WithinDays) + "::int * interval '1 day'))", nil
		}
		v, ok := r.Value.(string)
		if !ok {
			return "", ErrInvalid
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return "", ErrInvalid
		}
		return "(" + expr + " " + op + " " + c.bind(t.UTC().Format(time.RFC3339Nano)) + "::timestamptz)", nil
	}
	// Activity rules always require a bounded time window. Web events must
	// have an authenticated contact_id; anonymous sessions never identify a contact.
	if r.Field == "email_activity" || r.Field == "web_pageview" || r.Field == "web_conversion" {
		if r.ListID != "" || r.Value != nil || r.Currency != "" || r.WithinDays < 1 || r.WithinDays > 365 ||
			(r.Op != "exists" && r.Op != "not_exists") {
			return "", ErrInvalid
		}
		if r.Field == "email_activity" {
			switch r.Event {
			case "open", "click", "delivered", "hard_bounce", "transient_bounce", "complaint", "rejected", "delayed":
			default:
				return "", ErrInvalid
			}
		} else if r.Field == "web_pageview" {
			if len(r.Event) > 512 || !strings.HasPrefix(r.Event, "/") || strings.HasPrefix(r.Event, "//") || strings.ContainsAny(r.Event, "?#\r\n\x00") {
				return "", ErrInvalid
			}
		} else if !namePattern.MatchString(r.Event) || len(r.Event) > 64 {
			return "", ErrInvalid
		}
		event, days := c.bind(r.Event), c.bind(r.WithinDays)
		window := func(column string) string {
			return " AND " + column + "<=now() AND " + column + ">=now()-(" + days + "::int * interval '1 day')"
		}
		var q string
		switch r.Field {
		case "email_activity":
			if r.Event == "open" || r.Event == "click" {
				q = "EXISTS (SELECT 1 FROM tracking_tokens t JOIN tracking_observations o ON o.token_hash=t.token_hash WHERE t.contact_id=c.id AND t.kind=" + event + window("o.observed_at") + ")"
			} else {
				q = "EXISTS (SELECT 1 FROM messages m JOIN delivery_events e ON e.message_id=m.id WHERE m.campaign_contact_id=c.id AND e.kind=" + event + window("e.occurred_at") + ")"
			}
		case "web_pageview":
			q = "EXISTS (SELECT 1 FROM web_analytics_events e WHERE e.contact_id=c.id AND e.kind='pageview' AND e.path=" + event + window("e.occurred_at") + ")"
		case "web_conversion":
			q = "EXISTS (SELECT 1 FROM web_analytics_events e WHERE e.contact_id=c.id AND e.kind='conversion' AND e.goal=" + event + window("e.occurred_at") + ")"
		}
		if r.Op == "not_exists" {
			q = "NOT " + q
		}
		return q, nil
	}
	switch r.Field {
	case "list":
		if !uuidPattern.MatchString(r.ListID) || r.Event != "" || r.Value != nil || r.WithinDays != 0 || r.Currency != "" {
			return "", ErrInvalid
		}
		if r.Op != "subscribed" && r.Op != "not_exists" {
			return "", ErrInvalid
		}
		q := "EXISTS (SELECT 1 FROM contact_subscriptions s WHERE s.contact_id=c.id AND s.list_id=" + c.bind(r.ListID) + "::uuid AND s.status='subscribed')"
		if r.Op == "not_exists" {
			q = "NOT " + q
		}
		return q, nil
	case "event", "rfm_recency", "rfm_frequency", "rfm_monetary":
		if r.ListID != "" {
			return "", ErrInvalid
		}
		eventField := "name"
		name := r.Event
		if r.Field != "event" {
			eventField = "goal_type"
			if name == "" {
				name = "purchase"
			}
			if !validGoal(name) {
				return "", ErrInvalid
			}
		}
		if !namePattern.MatchString(name) {
			return "", ErrInvalid
		}
		if r.Field == "rfm_monetary" {
			if !currencyPattern.MatchString(r.Currency) {
				return "", ErrInvalid
			}
		} else if r.Currency != "" {
			return "", ErrInvalid
		}
		where := "e.contact_id=c.id AND e." + eventField + "=" + c.bind(name) + " AND e.occurred_at<=now()"
		if r.WithinDays > 0 {
			where += " AND e.occurred_at>=now()-(" + c.bind(r.WithinDays) + "::int * interval '1 day')"
		}
		if r.Currency != "" {
			where += " AND e.goal_currency=" + c.bind(r.Currency)
		}
		if r.Field == "event" && (r.Op == "exists" || r.Op == "not_exists") {
			if r.Value != nil {
				return "", ErrInvalid
			}
			q := "EXISTS (SELECT 1 FROM contact_business_events e WHERE " + where + ")"
			if r.Op == "not_exists" {
				q = "NOT " + q
			}
			return q, nil
		}
		n, ok := number(r.Value)
		if !ok || n < 0 || r.Op != "gte" && r.Op != "lte" {
			return "", ErrInvalid
		}
		expr := "count(*)::numeric"
		if r.Field == "rfm_recency" {
			expr = "extract(epoch from (now()-max(e.occurred_at)))/86400"
		}
		if r.Field == "rfm_monetary" {
			expr = "coalesce(sum(e.goal_value),0)"
		}
		op := ">="
		if r.Op == "lte" {
			op = "<="
		}
		return "((SELECT " + expr + " FROM contact_business_events e WHERE " + where + ") " + op + " " + c.bind(n) + "::numeric)", nil
	}
	if r.ListID != "" || r.Event != "" || r.WithinDays != 0 || r.Currency != "" {
		return "", ErrInvalid
	}
	var expr, typ string
	switch r.Field {
	case "email":
		expr = "c.email"
		typ = "string"
	case "first_name", "last_name", "language", "timezone":
		expr = "c.profile->>" + c.bind(r.Field)
		typ = "string"
	default:
		if !strings.HasPrefix(r.Field, "custom.") || !keyPattern.MatchString(strings.TrimPrefix(r.Field, "custom.")) {
			return "", ErrInvalid
		}
		key := c.bind(strings.TrimPrefix(r.Field, "custom."))
		expr = "c.profile->'custom'->" + key + "::text"
		typ = "json"
	}
	if r.Op == "exists" || r.Op == "not_exists" {
		if r.Value != nil {
			return "", ErrInvalid
		}
		q := "(" + expr + " IS NOT NULL)"
		if typ == "json" {
			q = "(" + expr + " IS NOT NULL AND jsonb_typeof(" + expr + ") <> 'null')"
		}
		if r.Op == "not_exists" {
			q = "NOT " + q
		}
		return q, nil
	}
	if typ == "json" {
		jsonExpr := expr
		switch r.Value.(type) {
		case float64:
			if _, ok := number(r.Value); !ok {
				return "", ErrInvalid
			}
			expr = "(CASE WHEN jsonb_typeof(" + jsonExpr + ")='number' THEN (" + jsonExpr + " #>> '{}')::numeric END)"
			typ = "number"
		case bool:
			if r.Op != "eq" && r.Op != "ne" {
				return "", ErrInvalid
			}
			op := "="
			if r.Op == "ne" {
				op = "<>"
			}
			return "(CASE WHEN jsonb_typeof(" + jsonExpr + ")='boolean' THEN (" + jsonExpr + " #>> '{}')::boolean END " + op + " " + c.bind(r.Value) + "::boolean)", nil
		case string:
			expr = "(CASE WHEN jsonb_typeof(" + jsonExpr + ")='string' THEN (" + jsonExpr + " #>> '{}') END)"
			typ = "string"
		default:
			return "", ErrInvalid
		}
	}

	op := ""
	switch r.Op {
	case "eq":
		op = "="
	case "ne":
		op = "<>"
	case "gte":
		op = ">="
	case "lte":
		op = "<="
	case "contains":
		op = "contains"
	default:
		return "", ErrInvalid
	}
	if typ == "number" {
		if _, ok := number(r.Value); !ok || op == "contains" {
			return "", ErrInvalid
		}
		return "(" + expr + " " + op + " " + c.bind(r.Value) + "::numeric)", nil
	}

	v, ok := r.Value.(string)
	if !ok || len(v) > 1024 || op == ">=" || op == "<=" {
		return "", ErrInvalid
	}
	if op == "contains" {
		return "(position(lower(" + c.bind(v) + "::text) in lower(" + expr + "))>0)", nil
	}
	return "(" + expr + " " + op + " " + c.bind(v) + "::text)", nil
}
func validGoal(s string) bool {
	switch s {
	case "purchase", "subscription", "lead", "signup", "booking", "trial", "other":
		return true
	}
	return false
}

// RequiredPermissions returns the data-source permissions needed to evaluate a rule.
// Call Compile first to validate the rule and bound recursion.
func RequiredPermissions(rule Rule) []string {
	permissions := map[string]bool{"contacts:read": true}
	var visit func(Rule)
	visit = func(x Rule) {
		switch x.Field {
		case "list":
			permissions["lists:read"] = true
		case "event", "rfm_recency", "rfm_frequency", "rfm_monetary", "last_activity":
			permissions["events:read"] = true
		case "email_activity":
			permissions["tracking:read"] = true
		case "web_pageview", "web_conversion":
			permissions["analytics:read"] = true
		}
		for _, child := range x.Rules {
			visit(child)
		}
	}
	visit(rule)
	out := []string{"contacts:read"}
	if permissions["events:read"] {
		out = append(out, "events:read")
	}
	if permissions["lists:read"] {
		out = append(out, "lists:read")
	}
	if permissions["tracking:read"] {
		out = append(out, "tracking:read")
	}
	if permissions["analytics:read"] {
		out = append(out, "analytics:read")
	}
	return out
}
