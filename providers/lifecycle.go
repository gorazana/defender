package providers

import (
	"github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/database"
	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/kernel/extension"
	"github.com/gorazana/defender/database/migrations"
	tenantmigrations "github.com/gorazana/defender/database/migrations/tenant"
	"github.com/gorazana/defender/database/seeders"
)

func (p *AccessProvider) registerLifecycle(r extension.Registrar) {
	database.Migrations.Add(r, &migrations.CreateUsersTable{}, &migrations.CreateAuthorizationTables{}, &migrations.AddRoleDisplayNames{}, &migrations.AddUserStatus{}, &migrations.AddGrantIndexes{}, &migrations.AddAccountSecurity{}, &migrations.CreateAccountSessions{}, &migrations.AddTwoFactor{}, &migrations.CreateExternalIdentities{}, &migrations.AddSessionPruneIndex{}, &migrations.AddPasswordChangeRequired{}, &migrations.CreateAccountAvatars{}, &migrations.AddSearchIndexes{})
	database.ScopedMigrations.Add(r, tenantmigrations.CreateMemberAccessTables(), tenantmigrations.AddMemberUserStatus(), tenantmigrations.AddMemberGrantIndexes(), tenantmigrations.AddMemberAccountSecurity(), tenantmigrations.CreateMemberAccountSessions(), tenantmigrations.AddMemberTwoFactor(), tenantmigrations.CreateMemberExternalIdentities(), tenantmigrations.AddMemberSessionPruneIndex(), tenantmigrations.AddMemberPasswordChangeRequired(), tenantmigrations.CreateMemberAccountAvatars(), tenantmigrations.AddMemberSearchIndexes(), tenantmigrations.CreateAccessPersonAccounts())
	security.Declarations.Add(r, p.Permissions...)
	_, installationPermissions := permissionCatalogues(p.Permissions)
	database.Seeders.Add(r,
		&seeders.PermissionSeeder{Owner: "access", Definitions: installationPermissions},
		&seeders.RoleSeeder{},
		&seeders.UserSeeder{},
		&seeders.DatabaseSeeder{Permissions: installationPermissions},
	)
	pipeline.Routes.Add(r, p.Routes...)
}
