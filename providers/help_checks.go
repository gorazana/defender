package providers

import (
	"context"
	c "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/repositories"
	"strings"
)

func helpInvite(ctx context.Context, a c.HelpActor) (bool, error) {
	return repositories.HelpInvitedWithRole(ctx, a.UserID())
}
func helpMfa(ctx context.Context, a c.HelpActor) (bool, error) {
	state, err := (repositories.AccountStore{}).TwoFactor(ctx, a.UserID())
	return state.EnabledAt != nil, err
}
func helpProfile(ctx context.Context, a c.HelpActor) (bool, error) {
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return false, err
	}
	user, err := users.Get(ctx, a.UserID())
	if err != nil {
		return false, err
	}
	return user.Active() && strings.TrimSpace(user.Name) != "" && strings.TrimSpace(user.Email) != "", nil
}
