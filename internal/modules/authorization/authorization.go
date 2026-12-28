package authorization

// Grant is a permission bound to exactly one tenant and optionally one workspace.
// An empty workspace denotes tenant scope, not access to every workspace.
type Grant struct {
	TenantID    string
	WorkspaceID string
	Permission  string
}

func Allowed(grants []Grant, tenant, workspace, permission string) bool {
	if tenant == "" || permission == "" {
		return false
	}
	for _, g := range grants {
		if g.TenantID == tenant && g.WorkspaceID == workspace && g.Permission == permission {
			return true
		}
	}
	return false
}
