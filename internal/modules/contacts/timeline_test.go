package contacts

import (
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"testing"
)

func TestTimelineRuleSources(t *testing.T) {
	rule := segmentrules.Rule{Op: "and", Rules: []segmentrules.Rule{
		{Field: "email", Op: "contains", Value: "example"},
		{Op: "or", Rules: []segmentrules.Rule{{Field: "list", Op: "not_exists"}, {Field: "last_activity", Op: "not_exists"}}},
	}}
	for _, tc := range []struct {
		access  TimelineAccess
		allowed bool
	}{
		{TimelineAccess{}, false},
		{TimelineAccess{Lists: true}, false},
		{TimelineAccess{Events: true}, false},
		{TimelineAccess{Lists: true, Events: true}, true},
	} {
		if got := ruleSources(rule, tc.access); got != tc.allowed {
			t.Errorf("%+v: got %v", tc.access, got)
		}
	}
}
