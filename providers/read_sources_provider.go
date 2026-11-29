package providers

import (
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/documents"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"
)

// AccessReadSourcesProvider registers tenant accounts as a neutral read source.
// Without a read-source registry it registers nothing.
type AccessReadSourcesProvider struct{}

func (*AccessReadSourcesProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Dependencies: []string{corecontracts.ReadSourceRegistryBinding, corecontracts.PermissionCheckerBinding},
	}
}

func (*AccessReadSourcesProvider) Register(foundation.Application) {}

func (*AccessReadSourcesProvider) Boot(app foundation.Application) {
	registry, err := resolve[corecontracts.ReadSourceRegistry](app, corecontracts.ReadSourceRegistryBinding)
	if err != nil {
		return
	}
	if err := registry.RegisterSource(documents.NewAccounts()); err != nil {
		panic(err)
	}
}

func (*AccessReadSourcesProvider) EnabledWithBindings() []string {
	return []string{corecontracts.ReadSourceRegistryBinding}
}
