package repositories

import (
	coresecurity "github.com/gorazana/core/contracts/security"
	"strings"
	"testing"
)

func TestRegisteredTenantCatalogueAcceptsOnlyDeclaredTenancyCapabilities(t *testing.T) {
	trusted := map[string]bool{"tenancy.profile.view": true, "tenancy.profile.update": true}
	for _, tc := range []struct {
		name, owner string
		want        bool
	}{
		{"tenancy.profile.view", "tenancy", true},
		{"tenancy.profile.update", "tenancy", true},
		{"tenancy.profile.delete", "tenancy", false},
		{"tenancy.tenants.update", "tenancy", false},
		{"tenancy.platform_tenants.view", "tenancy", false},
		{"tenancy..profile.view", "tenancy", false},
		{"access.users.view", "access", true},
		{"access.platform_users.view", "access", false},
		{"documentation.templates.view", "documentation", true},
	} {
		t.Run(tc.name+"/"+tc.owner, func(t *testing.T) {
			d := coresecurity.Permission{Name: tc.name}
			if got := registeredPermissionAllowed(d, trusted); got != tc.want {
				t.Fatalf("accepted = %v, want %v", got, tc.want)
			}
			if tc.owner == "tenancy" && registeredPermissionAllowed(d, nil) {
				t.Fatal("unregistered Tenancy permission accepted")
			}
		})
	}
	if registeredPermissionAllowed(coresecurity.Permission{Name: "tenancy.profile.view", Label: strings.Repeat("x", 256)}, trusted) {
		t.Fatal("oversized description accepted")
	}
}
