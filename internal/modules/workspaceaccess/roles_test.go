package workspaceaccess

import "testing"

func TestTemplateReadRoles(t *testing.T) {
	for _, role := range []string{"owner", "admin", "editor", "viewer"} {
		if !RoleAllows(role, "templates:read") {
			t.Errorf("%s cannot read templates", role)
		}
	}
	if RoleAllows("viewer", "templates:write") || RoleAllows("unknown", "templates:read") {
		t.Fatal("unexpected template permission")
	}
}
