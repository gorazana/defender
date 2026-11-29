package providers

import (
	"context"
	"errors"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/documents"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"
)

// AccessDataProvider offers tenant accounts to the data module as an import
// target and an export source through core contracts. It is optional: without a data registry it
// registers nothing.
type AccessDataProvider struct{}

func (*AccessDataProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Dependencies: []string{corecontracts.DataRegistryBinding, corecontracts.PermissionCheckerBinding},
	}
}

func (*AccessDataProvider) Register(foundation.Application) {}

func (*AccessDataProvider) Boot(app foundation.Application) {
	registry, err := resolve[corecontracts.DataRegistry](app, corecontracts.DataRegistryBinding)
	if err != nil {
		return
	}
	accounts := documents.NewAccounts()
	accounts.Invite = inviteImported
	if err := registry.RegisterImportTarget(accounts.Target()); err != nil {
		panic(err)
	}
	if err := registry.RegisterExportSource(accounts.Export()); err != nil {
		panic(err)
	}
}

func (*AccessDataProvider) EnabledWithBindings() []string {
	return []string{corecontracts.DataRegistryBinding}
}

// inviteImported emails invitations to accounts an import created. The
// per-person issue limit applies; an account that cannot be invited now is
// invited again from user administration.
func inviteImported(ctx context.Context, emails []string) error {
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return err
	}
	passwords, err := facades.Resolve[contracts.PasswordHasher](contracts.PasswordHasherBinding)
	if err != nil {
		return err
	}
	invitations := recovery(users, users, passwords)
	for _, email := range emails {
		user, err := users.FindByEmail(ctx, email)
		if err != nil {
			return err
		}
		if err := invitations.Invite(ctx, user, security.InviteMail(ctx)); err != nil && !errors.Is(err, usecases.ErrTooManyRequests) && !errors.Is(err, usecases.ErrNotInvited) {
			return err
		}
	}
	return nil
}
