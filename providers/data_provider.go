package providers

import (
	"context"
	"errors"

	coresecurity "github.com/gorazana/core/contracts/security"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/documents"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"
)

// AccessDataProvider offers tenant accounts to the data module as an import
// target and an export source through core contracts. Registry.Providers omits
// it when no data registry is selected.
type AccessDataProvider struct{}

var _ module.Integration = (*AccessDataProvider)(nil)

func (*AccessDataProvider) Integrates() []string {
	return []string{corecontracts.DataRegistryBinding}
}

func (*AccessDataProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Dependencies: []string{corecontracts.DataRegistryBinding, coresecurity.PermissionsBinding, contracts.PasswordHasherBinding},
	}
}

func (*AccessDataProvider) Register(foundation.Application) {}

func (*AccessDataProvider) Boot(app foundation.Application) {
	mustRegisterIntegration[corecontracts.DataRegistry](app, corecontracts.DataRegistryBinding, func(registry corecontracts.DataRegistry) error {
		accounts := integrationAccounts(app)
		accounts.Invite = func(ctx context.Context, emails []string) error { return inviteImported(app, ctx, emails) }
		if err := registry.RegisterImportTarget(accounts.Target()); err != nil {
			return err
		}
		return registry.RegisterExportSource(accounts.Export())
	})
}

// inviteImported emails invitations to accounts an import created. The
// per-person issue limit applies; an account that cannot be invited now is
// invited again from user administration.
func inviteImported(app foundation.Application, ctx context.Context, emails []string) error {
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return err
	}
	passwords, err := resolveIntegration[contracts.PasswordHasher](app, contracts.PasswordHasherBinding)
	if err != nil {
		return err
	}
	invitations := recovery(users, passwords)
	for _, email := range emails {
		user, err := users.FindByEmail(ctx, email)
		if err != nil {
			return err
		}
		// Mail only: an import shows no link; without mail the account is
		// given a link from the users page (New link).
		if _, err := invitations.IssueInvite(ctx, user, usecases.MailOnly); err != nil && !errors.Is(err, usecases.ErrTooManyRequests) && !errors.Is(err, usecases.ErrNotInvited) && !errors.Is(err, usecases.ErrMailNotReady) {
			return err
		}
	}
	return nil
}

func integrationAccounts(app foundation.Application) *documents.Accounts {
	accounts := documents.NewAccounts()
	accounts.Checker = func() (contracts.AccountPermissions, error) {
		return security.AccountChecker{}, nil
	}
	accounts.Passwords = func() (contracts.PasswordHasher, error) {
		return resolveIntegration[contracts.PasswordHasher](app, contracts.PasswordHasherBinding)
	}
	return accounts
}
