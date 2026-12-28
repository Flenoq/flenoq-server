package authorization

import "testing"

func TestIsolation(t *testing.T) {
	grants := []Grant{{"tenant-a", "workspace-a", "messages:read"}, {"tenant-a", "", "workspaces:create"}}
	for _, tc := range []struct {
		tenant, workspace, permission string
		want                          bool
	}{
		{"tenant-a", "workspace-a", "messages:read", true},
		{"tenant-b", "workspace-a", "messages:read", false},
		{"tenant-a", "workspace-b", "messages:read", false},
		{"tenant-a", "", "messages:read", false},
		{"tenant-a", "workspace-a", "workspaces:create", false},
		{"", "", "", false},
	} {
		if Allowed(grants, tc.tenant, tc.workspace, tc.permission) != tc.want {
			t.Errorf("unexpected access: %+v", tc)
		}
	}
}
