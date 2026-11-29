package repositories

import (
	"strings"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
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
		{"tenancy.profile.view", "other", false},
		{"access.users.view", "access", true},
		{"access.platform_users.view", "access", false},
		{"documentation.templates.view", "documentation", true},
	} {
		t.Run(tc.name+"/"+tc.owner, func(t *testing.T) {
			d := corecontracts.PermissionDefinition{Name: tc.name, Module: tc.owner}
			if got := registeredPermissionAllowed(d, trusted); got != tc.want {
				t.Fatalf("accepted = %v, want %v", got, tc.want)
			}
			if tc.owner == "tenancy" && registeredPermissionAllowed(d, nil) {
				t.Fatal("unregistered Tenancy permission accepted")
			}
		})
	}
	if registeredPermissionAllowed(corecontracts.PermissionDefinition{Name: "tenancy.profile.view", Module: "tenancy", Description: strings.Repeat("x", 256)}, trusted) {
		t.Fatal("oversized description accepted")
	}
}
