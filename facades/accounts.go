// Package facades provides typed access to Defender services in a booted application.
package facades

import (
	"github.com/gorazana/core/contracts"
	corefacades "github.com/gorazana/core/facades"
)

// Accounts resolves the landlord account lookup service. Its operations always
// use the landlord realm, including when the caller has a tenant context.
func Accounts() (contracts.LandlordAccounts, error) {
	return corefacades.Resolve[contracts.LandlordAccounts](contracts.LandlordAccountsBinding)
}
