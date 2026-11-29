package security_test

import (
	"context"
	contractauth "github.com/goravel/framework/contracts/auth"
	mockshttp "github.com/goravel/framework/mocks/http"
	mockssession "github.com/goravel/framework/mocks/session"
	"github.com/stretchr/testify/mock"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/security"
	"testing"
)

type capturedTenantAuth struct {
	contractauth.Auth
	provider contractauth.UserProviderFunc
	guard    contractauth.GuardFunc
}

func (a *capturedTenantAuth) Provider(name string, fn contractauth.UserProviderFunc) {
	if name != "tenant" {
		panic("wrong provider")
	}
	a.provider = fn
}
func (a *capturedTenantAuth) Extend(name string, fn contractauth.GuardFunc) {
	if name != "tenant-session" {
		panic("wrong guard")
	}
	a.guard = fn
}

type memberProviderUsers struct{ users map[uint]*domain.User }

func (u *memberProviderUsers) EmailExists(context.Context, string) (bool, error) { return false, nil }
func (u *memberProviderUsers) FindByEmail(context.Context, string) (*domain.User, error) {
	return nil, contracts.ErrUserNotFound
}
func (u *memberProviderUsers) Create(context.Context, *domain.User) error { return nil }
func (u *memberProviderUsers) FindByID(_ context.Context, id uint) (*domain.User, error) {
	user, ok := u.users[id]
	if !ok {
		return nil, contracts.ErrUserNotFound
	}
	return user, nil
}
func TestTenantNativeGuardBindsSessionKeyToTenant(t *testing.T) {
	registry := &capturedTenantAuth{}
	security.RegisterMemberGuard(registry)
	sharedSession := mockssession.NewSession(t)
	sharedSession.EXPECT().Get("auth_tenant_1_id", nil).Return("7").Once()
	sharedSession.EXPECT().Get("auth_tenant_2_id", nil).Return(nil).Once()
	users := &memberProviderUsers{users: map[uint]*domain.User{7: {}}}
	users.users[7].ID = 7
	provider := &security.MemberUserProvider{Users: users}
	for _, tenant := range []uint{1, 2} {
		scoped := corecontracts.WithTenantScope(context.Background(), corecontracts.TenantScope{TenantID: tenant, Connection: "shared"})
		request := mockshttp.NewContextRequest(t)
		request.EXPECT().Session().Return(sharedSession)
		ctx := mockshttp.NewContext(t)
		ctx.EXPECT().Value(mock.Anything).RunAndReturn(scoped.Value)
		ctx.EXPECT().Request().Return(request)
		guard, err := registry.guard(ctx, "tenant", provider)
		if err != nil {
			t.Fatal(err)
		}
		var user domain.User
		err = guard.User(&user)
		if tenant == 1 && (err != nil || user.ID != 7) {
			t.Fatalf("tenant1 session: %d %v", user.ID, err)
		}
		if tenant == 2 && err == nil {
			t.Fatal("tenant2 accepted tenant1 session")
		}
	}
}
func TestTenantUserProviderRejectsDeletedIdentity(t *testing.T) {
	users := &memberProviderUsers{users: map[uint]*domain.User{7: {}}}
	users.users[7].ID = 7
	p := &security.MemberUserProvider{Users: users}
	var user domain.User
	if err := p.RetriveByID(&user, "7"); err != nil {
		t.Fatal(err)
	}
	delete(users.users, 7)
	if err := p.RetriveByID(&user, "7"); err == nil {
		t.Fatal("deleted tenant account accepted")
	}
	if _, err := p.GetID(user); err == nil {
		t.Fatal("deleted account accepted for login")
	}
	if err := p.RetriveByID(&user, "-7"); err == nil {
		t.Fatal("negative ID accepted")
	}
	if err := p.RetriveByID(new(string), "7"); err == nil {
		t.Fatal("invalid target accepted")
	}
}

func TestTenantOwnerProvisioningRejectsInvalidCredentialsBeforeHashing(t *testing.T) {
	adapter := &security.TenantAccounts{}
	for _, input := range []corecontracts.TenantOwnerInput{
		{Name: "Owner", Email: "owner@example.test", Password: "short"},
		{Name: "Owner", Email: "owner@example.test", Password: "éééé"},
		{Name: "Owner", Email: "owner@example.test", Password: "ééééééééééééééééééééééééééééééééééééé"},
		{Name: "Owner", Email: "invalid", Password: "Long-enough"},
		{Name: "", Email: "owner@example.test", Password: "Long-enough"},
	} {
		if _, _, err := adapter.ProvisionOwner(context.Background(), input); err != corecontracts.ErrInvalidTenantOwner {
			t.Fatalf("invalid owner input accepted: %v", err)
		}
	}
}
