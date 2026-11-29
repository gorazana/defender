package security

import (
	"context"
	"errors"
	"strings"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
)

// LandlordAccounts implements core/contracts.LandlordAccounts over the
// landlord user repository. Only active accounts qualify.
type LandlordAccounts struct{ Users contracts.UserRepository }

var _ corecontracts.LandlordAccounts = LandlordAccounts{}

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
