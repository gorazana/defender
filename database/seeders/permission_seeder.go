package seeders

import (
	coreauthz "github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
)

type PermissionSeeder struct {
	Definitions []corecontracts.PermissionDefinition
}

func (*PermissionSeeder) Signature() string { return "AccessPermissionSeeder" }
func (s *PermissionSeeder) Run() error      { return coreauthz.SeedPermissions(s.Definitions) }
