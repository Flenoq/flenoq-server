package campaigns

import (
	"context"
	"errors"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
)

func TestCampaignPermissions(t *testing.T) {
	if !workspaceaccess.RoleAllows("viewer", "campaigns:read") || workspaceaccess.RoleAllows("viewer", "campaigns:write") || !workspaceaccess.RoleAllows("editor", "campaigns:write") {
		t.Fatal("incorrect role permissions")
	}
	svc := Service{}
	_, e := svc.Execute(context.Background(), nil, "ws", "schedule", Input{}, func(p string) bool { return p == "campaigns:write" })
	if !errors.Is(e, ErrDenied) {
		t.Fatal("scheduling must also require send permission", e)
	}
	_, e = svc.Execute(context.Background(), nil, "ws", "preview", Input{Definition: Definition{Name: "x", ListID: "11111111-1111-1111-1111-111111111111", TemplateVersionID: "22222222-2222-2222-2222-222222222222", ProviderID: "33333333-3333-3333-3333-333333333333"}}, func(p string) bool { return p == "campaigns:read" })
	if !errors.Is(e, ErrDenied) {
		t.Fatal("preview must require source permissions", e)
	}
}
