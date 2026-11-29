package providers

import (
	contractshttp "github.com/goravel/framework/contracts/http"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/http/controllers"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

// ControllerFor creates tenant application dependencies inside the resolver's
// request lock; landlord requests keep the existing immutable controller graph.
func ControllerFor(ctx contractshttp.Context) (*controllers.Controller, error) {
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return facades.Resolve[*controllers.Controller](ControllerBinding)
	}
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	passwords, err := facades.Resolve[contracts.PasswordHasher](contracts.PasswordHasherBinding)
	if err != nil {
		return nil, err
	}
	sessions := &security.MemberSessions{}
	register := usecases.NewRegister(users, passwords)
	register.Policy = repositories.ExternalIdentities{}
	login := usecases.NewLogin(users, passwords, sessions)
	login.Policy = repositories.ExternalIdentities{}
	return controllers.NewController(register, login, usecases.NewLogout(sessions), usecases.NewCurrentUser(users, sessions), usecases.NewChangePassword(users, passwords, sessions), recovery(users, users, passwords), devices(), twoFactor(users, passwords)).WithAvatars(usecases.Avatars{Store: repositories.AccountStore{}}), nil
}
func AdminControllerFor(ctx contractshttp.Context) (*controllers.AdminController, error) {
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return facades.Resolve[*controllers.AdminController](AdminControllerBinding)
	}
	users, roles, permissions, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	passwords, err := facades.Resolve[contracts.PasswordHasher](contracts.PasswordHasherBinding)
	if err != nil {
		return nil, err
	}
	return controllers.NewAdminController(usecases.NewManageUsers(users, roles, permissions, passwords), usecases.NewManageRoles(users, roles, permissions), usecases.NewPermissionCatalogue(permissions), recovery(users, users, passwords), twoFactor(users, passwords)), nil
}
