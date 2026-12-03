package seeders_test

import (
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/defender/database/seeders"
	"testing"
)

func TestPermissionCatalogueRejectsInvalidAndDuplicateGrants(t *testing.T) {
	valid := coresecurity.Permission{Name: "access.users.view", Label: "View users"}
	for _, definitions := range [][]coresecurity.Permission{
		{{Name: "users.*", Label: "Wildcard"}},
		{{Name: "users", Label: "No action"}},
		{{Name: "reports.records.view", Label: "Foreign owner"}},
		{valid, valid},
	} {
		if err := (&seeders.PermissionSeeder{Owner: "access", Definitions: definitions}).Run(); err == nil {
			t.Fatalf("invalid catalogue reached persistence: %v", err)
		}
	}
}
