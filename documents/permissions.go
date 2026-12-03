package documents

import (
	"context"
	coresecurity "github.com/gorazana/core/contracts/security"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/repositories"
)

// MemberPermissions implements the core TenantPermissionInstaller with
// Access's tenant catalogue tables. Registered lists every catalogue
// declared with module.TenantPermissions.
type MemberPermissions struct {
	Registered func() ([]coresecurity.Permission, error)
}

var _ corecontracts.TenantPermissionInstaller = MemberPermissions{}

func (p MemberPermissions) Install(ctx context.Context, definitions []coresecurity.Permission, grantOwner bool) (int, error) {
	return repositories.InstallMemberPermissions(ctx, definitions, grantOwner)
}

// InstallRegistered installs every registered tenant catalogue, Access's own
// included, in one transaction.
func (p MemberPermissions) InstallRegistered(ctx context.Context, grantOwner bool) (int, error) {
	if p.Registered == nil {
		return 0, nil
	}
	definitions, err := p.Registered()
	if err != nil {
		return 0, err
	}
	return repositories.InstallRegisteredPermissions(ctx, definitions, grantOwner)
}

// Prunable counts one module's permission rows and grants in the tenant in ctx.
func (p MemberPermissions) Prunable(ctx context.Context, module string) (corecontracts.PermissionPrune, error) {
	return repositories.PrunableMemberPermissions(ctx, module)
}

// Prune deletes one module's permission rows and grants from the tenant in ctx.
func (p MemberPermissions) Prune(ctx context.Context, module string) (corecontracts.PermissionPrune, error) {
	return repositories.PruneMemberPermissions(ctx, module)
}
