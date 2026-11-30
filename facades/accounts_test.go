package facades

import (
	"github.com/goravel/framework/foundation"
	foundationmock "github.com/goravel/framework/mocks/foundation"
	"github.com/gorazana/core/contracts"
	"testing"
)

func TestAccountsResolvesTypedBinding(t *testing.T) {
	app := foundationmock.NewApplication(t)
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
	want := &struct{ contracts.LandlordAccounts }{}
	app.On("Make", contracts.LandlordAccountsBinding).Return(want, nil).Once()
	got, err := Accounts()
	if err != nil || got != want {
		t.Fatalf("wrong resolved service: %T, %v", got, err)
	}
	app.On("Make", contracts.LandlordAccountsBinding).Return(struct{}{}, nil).Once()
	if got, err := Accounts(); err == nil || got != nil {
		t.Fatalf("accepted incompatible service: %v %v", got, err)
	}
}
