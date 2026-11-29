package seeders_test

import (
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/seeders"
	"testing"
)

func TestPermissionCatalogueRejectsInvalidAndDuplicateGrants(t *testing.T) {
	valid := corecontracts.PermissionDefinition{Name: "access.users.view", Module: "access", Description: "View users"}
	for _, definitions := range [][]corecontracts.PermissionDefinition{
		{{Name: "users.*", Module: "access", Description: "Wildcard"}},
		{{Name: "users", Module: "access", Description: "No action"}},
		{valid, valid},
	} {
		if err := (&seeders.PermissionSeeder{Definitions: definitions}).Run(); err == nil {
			t.Fatalf("invalid catalogue reached persistence: %v", err)
		}
	}
}
