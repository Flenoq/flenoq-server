package contacts

import (
	"github.com/Flenoq/flenoq-server/internal/modules/segmentrules"
	"testing"
)

func TestTimelineActivityRulePermissions(t *testing.T) {
	open := segmentrules.Rule{Field: "email_activity", Event: "open"}
	if ruleSources(open, TimelineAccess{Messages: true}) || ruleSources(open, TimelineAccess{Tracking: true}) || !ruleSources(open, TimelineAccess{Messages: true, Tracking: true}) {
		t.Fatal("email opens require both message and tracking permissions")
	}
	for _, tc := range []struct {
		field  string
		access TimelineAccess
	}{
		{"email_activity", TimelineAccess{Messages: true}},
		{"web_pageview", TimelineAccess{Analytics: true}},
		{"web_conversion", TimelineAccess{Analytics: true}},
	} {
		rule := segmentrules.Rule{Op: "and", Rules: []segmentrules.Rule{{Field: tc.field}}}
		if ruleSources(rule, TimelineAccess{Events: true, Lists: true}) {
			t.Errorf("%s exposed without permission", tc.field)
		}
		if !ruleSources(rule, tc.access) {
			t.Errorf("%s denied with permission", tc.field)
		}
	}
}
