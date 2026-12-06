package documents

import (
	"context"

	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/database/repositories"
)

// MemberPermissions implements the core TenantPermissionInstaller with
// Access's tenant catalogue tables and the owning application's declarations.
type MemberPermissions struct {
	App foundation.Application
}

var _ corecontracts.TenantPermissionInstaller = MemberPermissions{}

func (p MemberPermissions) Install(ctx context.Context, definitions []coresecurity.Permission, grantOwner bool) (int, error) {
	return repositories.InstallMemberPermissions(ctx, definitions, grantOwner)
}

// InstallRegistered installs every registered tenant catalogue, Access's own
// included, in one transaction.
func (p MemberPermissions) InstallRegistered(ctx context.Context, grantOwner bool) (int, error) {
	definitions, err := p.registered()
	if err != nil {
		return 0, err
	}
	return repositories.InstallRegisteredPermissions(ctx, p.App, definitions, grantOwner)
}

func (p MemberPermissions) registered() ([]coresecurity.Permission, error) {
	registry, err := module.Of(p.App)
	if err != nil {
		return nil, err
	}
	if _, err := registry.Observe(); err != nil {
		return nil, err
	}
	var definitions []coresecurity.Permission
	for _, permission := range coresecurity.Declarations.All(registry) {
		if permission.Available != coresecurity.InstallationOnly {
			definitions = append(definitions, permission)
		}
	}
	return definitions, nil
}

// Prunable counts one module's permission rows and grants in the tenant in ctx.
func (p MemberPermissions) Prunable(ctx context.Context, module string) (corecontracts.PermissionPrune, error) {
	return repositories.PrunableMemberPermissions(ctx, module)
}

// Prune deletes one module's permission rows and grants from the tenant in ctx.
func (p MemberPermissions) Prune(ctx context.Context, module string) (corecontracts.PermissionPrune, error) {
	return repositories.PruneMemberPermissions(ctx, module)
}
