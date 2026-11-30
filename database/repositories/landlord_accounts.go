package repositories

import (
	"context"

	corecontracts "github.com/gorazana/core/contracts"
)

var _ corecontracts.LandlordAccountDirectory = (*Users)(nil)

// LandlordAccountsByID always reads the landlord store, including when the
// caller is managing memberships from a tenant context. accountNames selects
// only identity and status columns, in batches of 500, and normalizes legacy
// empty statuses to active. Inactive and invited accounts remain visible.
func (r *Users) LandlordAccountsByID(ctx context.Context, ids []uint) (map[uint]corecontracts.LandlordAccount, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wanted := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id != 0 {
			wanted = append(wanted, id)
		}
	}
	users, err := r.accountNames(ctx, wanted)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	accounts := make(map[uint]corecontracts.LandlordAccount, len(users))
	for _, user := range users {
		accounts[user.ID] = corecontracts.LandlordAccount{ID: user.ID, Name: user.Name, Email: user.Email, Status: user.Status}
	}
	return accounts, nil
}
