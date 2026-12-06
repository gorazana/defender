package providers

import (
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/security"
)

// The four security ports (ADR-23 R39, R49). Each is bound by its own
// provider that binds nothing else, so an application can select another
// implementation of any one of them in config/core.go (ADR-21 R11).

// IdentityProvider binds security.identity: Defender's sessions.
type IdentityProvider struct{}

func (*IdentityProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Bindings:     []string{coresecurity.IdentityBinding},
		Dependencies: []string{binding.Orm, binding.Session},
	}
}

func (*IdentityProvider) Register(app foundation.Application) {
	app.Singleton(coresecurity.IdentityBinding, func(foundation.Application) (any, error) { return security.Identity{}, nil })
}

func (*IdentityProvider) Boot(foundation.Application) {}

// PermissionsProvider binds security.permissions: whole-tenant grants (R44).
type PermissionsProvider struct{}

func (*PermissionsProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Bindings:     []string{coresecurity.PermissionsBinding},
		Dependencies: []string{binding.Orm},
	}
}

func (*PermissionsProvider) Register(app foundation.Application) {
	app.Singleton(coresecurity.PermissionsBinding, func(foundation.Application) (any, error) {
		return security.Permissions{Accounts: repositories.NewAuthorization()}, nil
	})
}

func (*PermissionsProvider) Boot(foundation.Application) {}

// CatalogueProvider binds security.catalogue: the permission rows (R42).
type CatalogueProvider struct{}

func (*CatalogueProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Bindings:     []string{coresecurity.CatalogueBinding},
		Dependencies: []string{binding.Orm},
	}
}

func (*CatalogueProvider) Register(app foundation.Application) {
	app.Singleton(coresecurity.CatalogueBinding, func(foundation.Application) (any, error) { return repositories.Catalogue{}, nil })
}

func (*CatalogueProvider) Boot(foundation.Application) {}

// AccountsProvider binds security.accounts: accounts and invitations (R43).
type AccountsProvider struct{}

func (*AccountsProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Bindings:     []string{coresecurity.AccountsBinding},
		Dependencies: []string{binding.Orm, contracts.PasswordHasherBinding},
	}
}

func (*AccountsProvider) Register(app foundation.Application) {
	app.Singleton(coresecurity.AccountsBinding, func(app foundation.Application) (any, error) {
		passwords, err := resolve[contracts.PasswordHasher](app, contracts.PasswordHasherBinding)
		if err != nil {
			return nil, err
		}
		return security.Accounts{Passwords: passwords}, nil
	})
}

func (*AccountsProvider) Boot(foundation.Application) {}
