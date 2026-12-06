package providers

import (
	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/module"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"
)

// AccessReadSourcesProvider registers tenant accounts as a neutral read source.
// Registry.Providers omits it when no read-source registry is selected.
type AccessReadSourcesProvider struct{}

var _ module.Integration = (*AccessReadSourcesProvider)(nil)

func (*AccessReadSourcesProvider) Integrates() []string {
	return []string{corecontracts.ReadSourceRegistryBinding}
}

func (*AccessReadSourcesProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Dependencies: []string{corecontracts.ReadSourceRegistryBinding, coresecurity.PermissionsBinding},
	}
}

func (*AccessReadSourcesProvider) Register(foundation.Application) {}

func (*AccessReadSourcesProvider) Boot(app foundation.Application) {
	mustRegisterIntegration[corecontracts.ReadSourceRegistry](app, corecontracts.ReadSourceRegistryBinding, func(registry corecontracts.ReadSourceRegistry) error {
		return registry.RegisterSource(integrationAccounts(app))
	})
}
