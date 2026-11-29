package providers

import (
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/database/migrations"
	tenantmigrations "github.com/gorazana/defender/database/migrations/tenant"
	"github.com/gorazana/defender/database/seeders"
)

func (p *AccessProvider) registerLifecycle() {
	module.Migrations("access", module.IdentityMigrations, &migrations.CreateUsersTable{}, &migrations.CreateAuthorizationTables{}, &migrations.AddRoleDisplayNames{}, &migrations.AddUserStatus{}, &migrations.AddGrantIndexes{}, &migrations.AddAccountSecurity{}, &migrations.CreateAccountSessions{}, &migrations.AddTwoFactor{}, &migrations.CreateExternalIdentities{}, &migrations.AddSessionPruneIndex{}, &migrations.AddPasswordChangeRequired{}, &migrations.CreateAccountAvatars{}, &migrations.AddSearchIndexes{})
	module.TenantMigrations("access", module.IdentityMigrations, tenantmigrations.CreateMemberAccessTables(), tenantmigrations.AddMemberUserStatus(), tenantmigrations.AddMemberGrantIndexes(), tenantmigrations.AddMemberAccountSecurity(), tenantmigrations.CreateMemberAccountSessions(), tenantmigrations.AddMemberTwoFactor(), tenantmigrations.CreateMemberExternalIdentities(), tenantmigrations.AddMemberSessionPruneIndex(), tenantmigrations.AddMemberPasswordChangeRequired(), tenantmigrations.CreateMemberAccountAvatars(), tenantmigrations.AddMemberSearchIndexes(), tenantmigrations.CreateAccessPersonAccounts())
	// Access's own tenant catalogue is installed like every other module's,
	// so tenant:permissions also brings older tenants up to date.
	module.TenantPermissions("access", p.Permissions...)
	module.Seeders("access", module.CatalogueSeeds, &seeders.PermissionSeeder{Definitions: p.LandlordPermissions})
	module.Seeders("access", module.AccountSeeds, &seeders.RoleSeeder{}, &seeders.UserSeeder{})
	module.Seeders("access", module.EntrySeeds, &seeders.DatabaseSeeder{Permissions: p.LandlordPermissions})
	module.Routes("access", p.Routes...)
	registerSessionPruning()
}
