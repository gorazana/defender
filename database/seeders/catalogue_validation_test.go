package seeders_test

import (
	"github.com/gorazana/core/authz"
	"github.com/gorazana/core/contracts/security"
	"testing"
)

func TestPermissionCatalogueRejectsInvalidAndDuplicateGrants(t *testing.T) {
	valid := security.Permission{Name: "access.users.view", Label: "View users"}
	for _, definitions := range [][]security.Permission{
		{{Name: "users.*", Label: "Wildcard"}},
		{{Name: "users", Label: "No action"}},
		{{Name: "reports.records.view", Label: "Foreign owner"}},
		{valid, valid},
	} {
		if err := authz.SeedPermissions("access", definitions); err == nil {
			t.Fatalf("invalid catalogue reached persistence: %v", definitions)
		}
	}
}
