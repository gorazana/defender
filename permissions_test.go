package defender

import (
	"slices"
	"testing"

	"github.com/gorazana/core/contracts/security"
)

func TestPermissionCatalogueKeepsBothRealms(t *testing.T) {
	want := []string{
		"access.dashboard.view",
		"access.users.view", "access.users.create", "access.users.update", "access.users.delete",
		"access.roles.view", "access.roles.create", "access.roles.update", "access.roles.delete",
		"access.permissions.view", "access.permissions.create", "access.permissions.update", "access.permissions.delete",
		"access.users.invite", "access.users.reset_password", "access.users.reset_mfa", "access.security_policy.manage",
	}
	var names []string
	for _, declaration := range Permissions() {
		names = append(names, declaration.Name)
		if declaration.Available != security.Everywhere || declaration.Label == "" {
			t.Errorf("permission lost a catalogue or its label: %#v", declaration)
		}
	}
	if !slices.Equal(names, want) {
		t.Fatalf("access catalogue = %v; want %v", names, want)
	}
}
