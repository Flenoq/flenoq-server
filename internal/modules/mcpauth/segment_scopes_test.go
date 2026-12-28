package mcpauth

import "testing"

func TestEventSegmentScopes(t *testing.T) {
	got, ok := scopes("events:read events:write segments:read segments:write")
	if !ok || len(got) != 4 {
		t.Fatal("valid scopes rejected")
	}
	for _, raw := range []string{"events:read events:read", "segments:admin", "events:*", ""} {
		if _, ok := scopes(raw); ok {
			t.Errorf("accepted %q", raw)
		}
	}
}
