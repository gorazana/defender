package security

import (
	"context"
	"errors"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

type usersByEmail map[string]*domain.User

func (u usersByEmail) EmailExists(_ context.Context, email string) (bool, error) {
	_, ok := u[email]
	return ok, nil
}
func (u usersByEmail) FindByEmail(_ context.Context, email string) (*domain.User, error) {
	if user, ok := u[email]; ok {
		return user, nil
	}
	return nil, contracts.ErrUserNotFound
}
func (u usersByEmail) FindByID(context.Context, uint) (*domain.User, error) { return nil, nil }
func (u usersByEmail) Create(context.Context, *domain.User) error           { return nil }

func TestLandlordAccountsFindsActiveAccountsOnly(t *testing.T) {
	accounts := LandlordAccounts{Users: usersByEmail{
		"admin@example.test":    {Base: coredomain.Base{ID: 7}, Status: domain.StatusActive},
		"inactive@example.test": {Base: coredomain.Base{ID: 8}, Status: domain.StatusInactive},
	}}
	if id, err := accounts.LandlordUserID(context.Background(), " Admin@Example.test "); err != nil || id != 7 {
		t.Fatal(id, err)
	}
	for _, email := range []string{"inactive@example.test", "missing@example.test"} {
		if _, err := accounts.LandlordUserID(context.Background(), email); !errors.Is(err, corecontracts.ErrLandlordAccountNotFound) {
			t.Errorf("%s: %v", email, err)
		}
	}
}
