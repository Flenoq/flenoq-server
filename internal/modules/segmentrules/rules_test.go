package segmentrules

import (
	"reflect"
	"strings"
	"testing"
)

func TestCompileValidation(t *testing.T) {
	cases := []struct {
		rule  Rule
		valid bool
	}{
		{Rule{Field: "custom.flag", Op: "eq", Value: true}, true},
		{Rule{Field: "custom.flag", Op: "contains", Value: true}, false},
		{Rule{Field: "custom.score", Op: "gte", Value: 12.0}, true},
		{Rule{Field: "email", Op: "gte", Value: "a"}, false},
		{Rule{Field: "custom.x');DROP TABLE contacts;--", Op: "eq", Value: "x"}, false},
		{Rule{Field: "rfm_monetary", Op: "gte", Value: 10.0}, false},
		{Rule{Field: "rfm_monetary", Op: "gte", Value: 10.0, Currency: "EUR"}, true},
		{Rule{Field: "last_activity", Op: "gte", WithinDays: 30}, true},
		{Rule{Field: "last_activity", Op: "lte", WithinDays: 30}, false},
		{Rule{Field: "created_at", Op: "gte", Value: "2025-01-01T00:00:00Z"}, true},
		{Rule{Field: "updated_at", Op: "gte", Value: "yesterday"}, false},
		{Rule{Op: "and", Rules: []Rule{}}, false},
	}
	for _, c := range cases {
		_, _, err := Compile(c.rule)
		if (err == nil) != c.valid {
			t.Errorf("%+v valid=%v: %v", c.rule, c.valid, err)
		}
	}
}
func TestCompileParametersAndPermissions(t *testing.T) {
	attack := "' OR true; DROP TABLE contacts; --"
	sql, args, err := Compile(Rule{Field: "email", Op: "eq", Value: attack})
	if err != nil || strings.Contains(sql, attack) || len(args) != 1 || args[0] != attack {
		t.Fatal(sql, args, err)
	}
	sql, _, err = Compile(Rule{Field: "custom.flag", Op: "eq", Value: true})
	if err != nil || !strings.Contains(sql, "jsonb_typeof") || !strings.Contains(sql, "'boolean'") {
		t.Fatal(sql, err)
	}
	perms := RequiredPermissions(Rule{Op: "and", Rules: []Rule{{Field: "list"}, {Field: "last_activity"}}})
	if !reflect.DeepEqual(perms, []string{"contacts:read", "events:read", "lists:read"}) {
		t.Fatal(perms)
	}
}

func TestActivityRules(t *testing.T) {
	cases := []struct {
		rule       Rule
		valid      bool
		permission string
	}{
		{Rule{Field: "email_activity", Op: "exists", Event: "open", WithinDays: 30}, true, "tracking:read"},
		{Rule{Field: "email_activity", Op: "not_exists", Event: "delivered", WithinDays: 1}, true, "tracking:read"},
		{Rule{Field: "web_pageview", Op: "exists", Event: "/pricing", WithinDays: 365}, true, "analytics:read"},
		{Rule{Field: "web_conversion", Op: "exists", Event: "purchase", WithinDays: 30}, true, "analytics:read"},
		{Rule{Field: "email_activity", Op: "exists", Event: "open"}, false, ""},
		{Rule{Field: "web_pageview", Op: "exists", Event: "/x?secret=1", WithinDays: 30}, false, ""},
		{Rule{Field: "web_conversion", Op: "eq", Event: "purchase", WithinDays: 30, Value: "x"}, false, ""},
		{Rule{Field: "web_conversion", Op: "exists", Event: "purchase", WithinDays: 366}, false, ""},
	}
	for _, c := range cases {
		sql, args, e := Compile(c.rule)
		if (e == nil) != c.valid {
			t.Fatal(c.rule, e)
		}
		if !c.valid {
			continue
		}
		if len(args) != 2 || strings.Contains(sql, c.rule.Event) && c.rule.Event != "open" && c.rule.Event != "delivered" {
			t.Fatal(sql, args)
		}
		found := false
		for _, p := range RequiredPermissions(c.rule) {
			if p == c.permission {
				found = true
			}
		}
		if !found {
			t.Fatal(c.rule, RequiredPermissions(c.rule))
		}
	}
}
