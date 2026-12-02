package security

import (
	contractshttp "github.com/goravel/framework/contracts/http"
	corecontracts "github.com/gorazana/core/contracts"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
)

// PasswordChangeRequired reports whether the person signed in to this
// request's realm holds a temporary password they must replace (PWD-01).
// Anonymous requests, bearer API tokens and synthetic identities are never
// held: a flagged person cannot have created a token. Each realm reads only
// its own account table, so a tenant account's flag never reaches the
// landlord and the reverse.
func PasswordChangeRequired(ctx contractshttp.Context) (bool, error) {
	if !ctx.Request().HasSession() {
		return false, nil
	}
	if _, handled, _ := corehttp.BearerIdentity(ctx); handled {
		return false, nil
	}
	id, err := (&Sessions{}).UserID(ctx)
	if err != nil || corecontracts.IdentityKindOf(id) != corecontracts.IdentityHuman {
		return false, nil
	}
	var users contracts.UserDirectory = repositories.NewUsers()
	if scope.From(ctx).Tenant != 0 {
		member, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			return false, err
		}
		users = member
	}
	return users.PasswordChangeRequired(ctx, id)
}
