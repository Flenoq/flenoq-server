package workspaceaccess

import "testing"

func TestEventSegmentRoles(t *testing.T) {
	for _, p := range []string{"events:read", "segments:read"} {
		for _, role := range []string{"owner", "admin", "editor", "viewer"} {
			if !RoleAllows(role, p) {
				t.Errorf("%s denied %s", role, p)
			}
		}
	}
	for _, p := range []string{"events:write", "segments:write"} {
		if RoleAllows("viewer", p) || !RoleAllows("editor", p) || RoleAllows("unknown", p) {
			t.Errorf("invalid write permissions for %s", p)
		}
	}
}
