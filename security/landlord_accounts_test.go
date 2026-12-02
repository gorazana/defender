package security

import (
	"context"
	"errors"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/kernel/errs"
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

func TestLandlordAccountDirectoryFailsClosedWithoutBatchCapability(t *testing.T) {
	accounts := LandlordAccounts{Users: usersByEmail{
		"active@example.test": {Base: coredomain.Base{ID: 7}, Status: domain.StatusActive},
	}}
	if got, err := accounts.LandlordAccountsByID(context.Background(), []uint{7}); errs.KindOf(err) != errs.Unavailable || len(got) != 0 {
		t.Fatalf("unsupported directory = %#v, %v", got, err)
	}
	if id, err := accounts.LandlordUserID(context.Background(), "active@example.test"); err != nil || id != 7 {
		t.Fatalf("existing owner lookup = %d, %v", id, err)
	}
}

type batchLandlordUsers struct {
	usersByEmail
	result map[uint]corecontracts.LandlordAccount
	err    error
	calls  int
}

func (u *batchLandlordUsers) LandlordAccountsByID(context.Context, []uint) (map[uint]corecontracts.LandlordAccount, error) {
	u.calls++
	return u.result, u.err
}

func TestLandlordAccountDirectoryUsesBatchCapability(t *testing.T) {
	users := &batchLandlordUsers{result: map[uint]corecontracts.LandlordAccount{7: {ID: 7, Name: "Operator", Status: domain.StatusActive}}}
	accounts := LandlordAccounts{Users: users}
	got, err := accounts.LandlordAccountsByID(context.Background(), []uint{7})
	if err != nil || len(got) != 1 || got[7].Name != "Operator" || users.calls != 1 {
		t.Fatalf("batch = %#v, %v, calls %d", got, err, users.calls)
	}
	users.err = errors.New("batch storage unavailable")
	if got, err := accounts.LandlordAccountsByID(context.Background(), []uint{7}); !errors.Is(err, users.err) || len(got) != 0 {
		t.Fatalf("batch failure = %#v, %v", got, err)
	}
}
