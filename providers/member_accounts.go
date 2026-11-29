package providers

import (
	"context"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

// memberAccounts is the value bound at MemberAccountsBinding: each call
// builds the use case on the tenant store of its context (it refuses
// outside a tenant).
type memberAccounts struct{}

var _ corecontracts.MemberAccounts = memberAccounts{}

func (memberAccounts) build(ctx context.Context) (*usecases.MemberAccounts, error) {
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return nil, corecontracts.ErrMemberInviteForbidden
	}
	users, roles, permissions, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	passwords, err := facades.Resolve[contracts.PasswordHasher](contracts.PasswordHasherBinding)
	if err != nil {
		return nil, err
	}
	checker, err := facades.Resolve[corecontracts.PermissionChecker](corecontracts.PermissionCheckerBinding)
	if err != nil {
		return nil, err
	}
	links, _ := facades.Resolve[corecontracts.AccountPersonLinks](corecontracts.AccountPersonLinksBinding)
	return &usecases.MemberAccounts{
		Manage: usecases.NewManageUsers(users, roles, permissions, passwords), Users: users, Roles: roles,
		Records: repositories.PersonAccounts{}, Invitations: recovery(users, users, passwords),
		Compose: func(ctx context.Context) usecases.Compose { return security.InviteMail(ctx) },
		Allows:  checker.Allows, Links: links,
		Audit:   func(ctx context.Context, event corecontracts.AuditEvent) { corehttp.Audit(ctx, event) },
		Ready:   (*security.TenantAccounts)(nil).InvitationsAvailable,
		Locales: configuredLocales,
	}, nil
}

func (m memberAccounts) InviteMember(ctx context.Context, in corecontracts.MemberInvite) (corecontracts.MemberInvitation, error) {
	u, err := m.build(ctx)
	if err != nil {
		return corecontracts.MemberInvitation{}, err
	}
	return u.InviteMember(ctx, in)
}

func (m memberAccounts) CanManageAccount(ctx context.Context, actor, accountID uint) (bool, error) {
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return false, nil
	}
	u, err := m.build(ctx)
	if err != nil {
		return false, err
	}
	return u.CanManageAccount(ctx, actor, accountID)
}

// configuredLocales are the locales the organisation offers (Localisation);
// nil (any) without it.
func configuredLocales(ctx context.Context) []string {
	resolver, err := facades.Resolve[corecontracts.LocaleResolver](corecontracts.LocaleResolverBinding)
	if err != nil {
		return nil
	}
	return resolver.Locales(ctx)
}

func (m memberAccounts) AccountOf(ctx context.Context, id uint) (corecontracts.MemberAccount, bool, error) {
	u, err := m.build(ctx)
	if err != nil {
		return corecontracts.MemberAccount{}, false, err
	}
	return u.AccountOf(ctx, id)
}

func (m memberAccounts) AccountByEmail(ctx context.Context, email string) (corecontracts.MemberAccount, bool, error) {
	u, err := m.build(ctx)
	if err != nil {
		return corecontracts.MemberAccount{}, false, err
	}
	return u.AccountByEmail(ctx, email)
}

func (m memberAccounts) GrantableRoles(ctx context.Context, actor uint) ([]corecontracts.MemberRole, error) {
	u, err := m.build(ctx)
	if err != nil {
		return nil, err
	}
	return u.GrantableRoles(ctx, actor)
}
