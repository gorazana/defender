package seeders

import (
	"github.com/goravel/framework/contracts/database/seeder"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/facades"
)

type DatabaseSeeder struct {
	Permissions []coresecurity.Permission
}

func (*DatabaseSeeder) Signature() string { return "AccessDatabaseSeeder" }

// Run executes auth's seeders in dependency order using Goravel's native runner.
func (s *DatabaseSeeder) Run() error {
	return facades.Seeder().CallOnce([]seeder.Seeder{
		&PermissionSeeder{Owner: "access", Definitions: s.Permissions},
		&RoleSeeder{},
		&UserSeeder{},
	})
}
