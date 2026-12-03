package providers

import (
	"github.com/gorazana/core/database"
	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/kernel/extension"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/database/migrations"
	tenantmigrations "github.com/gorazana/defender/database/migrations/tenant"
	"github.com/gorazana/defender/database/seeders"
)

func (p *AccessProvider) registerLifecycle(r extension.Registrar) {
	database.Migrations.Add(r, &migrations.CreateUsersTable{}, &migrations.CreateAuthorizationTables{}, &migrations.AddRoleDisplayNames{}, &migrations.AddUserStatus{}, &migrations.AddGrantIndexes{}, &migrations.AddAccountSecurity{}, &migrations.CreateAccountSessions{}, &migrations.AddTwoFactor{}, &migrations.CreateExternalIdentities{}, &migrations.AddSessionPruneIndex{}, &migrations.AddPasswordChangeRequired{}, &migrations.CreateAccountAvatars{}, &migrations.AddSearchIndexes{})
	module.TenantMigrations("access", module.IdentityMigrations, tenantmigrations.CreateMemberAccessTables(), tenantmigrations.AddMemberUserStatus(), tenantmigrations.AddMemberGrantIndexes(), tenantmigrations.AddMemberAccountSecurity(), tenantmigrations.CreateMemberAccountSessions(), tenantmigrations.AddMemberTwoFactor(), tenantmigrations.CreateMemberExternalIdentities(), tenantmigrations.AddMemberSessionPruneIndex(), tenantmigrations.AddMemberPasswordChangeRequired(), tenantmigrations.CreateMemberAccountAvatars(), tenantmigrations.AddMemberSearchIndexes(), tenantmigrations.CreateAccessPersonAccounts())
	// Access's own tenant catalogue is installed like every other module's,
	// so tenant:permissions also brings older tenants up to date.
	module.TenantPermissions("access", p.Permissions...)
	database.Seeders.Add(r,
		database.Seeder{Seeder: &seeders.PermissionSeeder{Owner: "access", Definitions: p.LandlordPermissions}},
		database.Seeder{Seeder: &seeders.RoleSeeder{}},
		database.Seeder{Seeder: &seeders.UserSeeder{}},
		database.Seeder{Seeder: &seeders.DatabaseSeeder{Permissions: p.LandlordPermissions}},
	)
	pipeline.Routes.Add(r, p.Routes...)
	registerSessionPruning()
}
