package providers

import (
	"context"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/database/repositories"
)

// AccessPrivacyProvider offers tenant accounts to Privacy as personal data.
// Registry.Providers omits it when no privacy registry is selected.
type AccessPrivacyProvider struct{}

var _ module.Integration = (*AccessPrivacyProvider)(nil)

func (*AccessPrivacyProvider) Integrates() []string {
	return []string{corecontracts.PrivacyRegistryBinding}
}

func (*AccessPrivacyProvider) Relationship() binding.Relationship {
	return binding.Relationship{Dependencies: []string{corecontracts.PrivacyRegistryBinding}}
}

func (*AccessPrivacyProvider) Register(foundation.Application) {}

// AccountPersonalData is the account provider; it erases last.
func AccountPersonalData(app foundation.Application) corecontracts.PersonalDataProvider {
	data := repositories.PersonalData{}
	// Erasing the account also forgets its person link (the person record
	// is Directory's, erased by its own provider).
	erase := func(ctx context.Context, subject corecontracts.PrivacySubject, mode string) (corecontracts.PersonalDataReport, error) {
		report, err := data.Erase(ctx, subject, mode)
		if err == nil {
			err = unlinkAccountPerson(app, ctx, subject.AccountID())
		}
		return report, err
	}
	return corecontracts.PersonalDataProvider{Key: "access.account", Labels: map[string]string{"en": "Account", "fr": "Compte"},
		Kinds: []string{corecontracts.PrivacySubjectAccount}, Order: 100, Export: data.Export, Erase: erase, Holds: data.Holds}
}

func (*AccessPrivacyProvider) Boot(app foundation.Application) {
	mustRegisterIntegration[corecontracts.PrivacyRegistry](app, corecontracts.PrivacyRegistryBinding, func(registry corecontracts.PrivacyRegistry) error {
		return registry.RegisterPersonalData(AccountPersonalData(app))
	})
}
