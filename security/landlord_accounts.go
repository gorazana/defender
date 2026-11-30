package security

import (
	"context"
	"errors"
	"fmt"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
)

// LandlordAccounts exposes the landlord user repository through core's
// provider-neutral account ports. Only active accounts qualify for owner lookup;
// directory reads preserve each account's status for the caller to check.
type LandlordAccounts struct{ Users contracts.UserRepository }

var _ corecontracts.LandlordAccounts = LandlordAccounts{}
var _ corecontracts.LandlordAccountDirectory = LandlordAccounts{}

func (a LandlordAccounts) LandlordUserID(ctx context.Context, email string) (uint, error) {
	user, err := a.Users.FindByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if errors.Is(err, contracts.ErrUserNotFound) || (err == nil && !user.Active()) {
		return 0, corecontracts.ErrLandlordAccountNotFound
	}
	if err != nil {
		return 0, err
	}
	return user.ID, nil
}

func (a LandlordAccounts) LandlordAccountsByID(ctx context.Context, ids []uint) (map[uint]corecontracts.LandlordAccount, error) {
	directory, ok := a.Users.(corecontracts.LandlordAccountDirectory)
	if !ok {
		return nil, fmt.Errorf("%w: landlord account directory", corecontracts.ErrUnavailable)
	}
	accounts, err := directory.LandlordAccountsByID(ctx, ids)
	if err != nil {
		return nil, err
	}
	return accounts, nil
}
