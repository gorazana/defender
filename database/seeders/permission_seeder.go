package seeders

import (
	coreauthz "github.com/gorazana/core/authz"
	coresecurity "github.com/gorazana/core/contracts/security"
)

type PermissionSeeder struct {
	Owner       string
	Definitions []coresecurity.Permission
}

func (*PermissionSeeder) Signature() string { return "AccessPermissionSeeder" }
func (s *PermissionSeeder) Run() error      { return coreauthz.SeedPermissions(s.Owner, s.Definitions) }
