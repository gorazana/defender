package providers

import (
	"context"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/repositories"
)

// AccessPrivacyProvider offers tenant accounts to Privacy as personal data.
// It is optional: without a privacy registry it registers nothing.
type AccessPrivacyProvider struct{}

func (*AccessPrivacyProvider) EnabledWithBindings() []string {
	return []string{corecontracts.PrivacyRegistryBinding}
}

func (*AccessPrivacyProvider) Relationship() binding.Relationship {
	return binding.Relationship{Dependencies: []string{corecontracts.PrivacyRegistryBinding}}
}

func (*AccessPrivacyProvider) Register(foundation.Application) {}

// AccountPersonalData is the account provider; it erases last.
func AccountPersonalData() corecontracts.PersonalDataProvider {
	data := repositories.PersonalData{}
	// Erasing the account also forgets its person link (the person record
	// is Directory's, erased by its own provider).
	erase := func(ctx context.Context, subject corecontracts.PrivacySubject, mode string) (corecontracts.PersonalDataReport, error) {
		report, err := data.Erase(ctx, subject, mode)
		if err == nil {
			if links, lerr := facades.Resolve[corecontracts.AccountPersonLinks](corecontracts.AccountPersonLinksBinding); lerr == nil {
				err = links.UnlinkAccount(ctx, subject.AccountID(), 0)
			}
		}
		return report, err
	}
	return corecontracts.PersonalDataProvider{Key: "access.account", Labels: map[string]string{"en": "Account", "fr": "Compte"},
		Kinds: []string{corecontracts.PrivacySubjectAccount}, Order: 100, Export: data.Export, Erase: erase, Holds: data.Holds}
}

func (*AccessPrivacyProvider) Boot(foundation.Application) {
	registry, err := facades.Resolve[corecontracts.PrivacyRegistry](corecontracts.PrivacyRegistryBinding)
	if err != nil {
		return
	}
	if err := registry.RegisterPersonalData(AccountPersonalData()); err != nil {
		panic(err)
	}
}
