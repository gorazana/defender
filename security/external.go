package security

import (
	"context"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/labels"
	"github.com/gorazana/defender/usecases"
)

// ExternalBridge resolves realm dependencies per operation; scoped repositories
// are never retained by the singleton.
type ExternalBridge struct{}

var _ contracts.ExternalIdentities = ExternalBridge{}

func (ExternalBridge) service(ctx context.Context) (*usecases.External, error) {
	var users contracts.UserRepository = repositories.NewUsers()
	var roles contracts.RoleRepository = repositories.NewRoles()
	var checker contracts.AccountPermissions = repositories.NewAuthorization()
	if scope.From(ctx).Tenant != 0 {
		u, r, _, c, e := repositories.NewMemberRepositories(ctx)
		if e != nil {
			return nil, e
		}
		users, roles, checker = u, r, c
	}
	passwords, e := facades.Resolve[contracts.PasswordHasher](contracts.PasswordHasherBinding)
	if e != nil {
		return nil, e
	}
	sessions := &Sessions{}
	return &usecases.External{Store: repositories.ExternalIdentities{}, Users: users, RolesStore: roles, Checker: checker, Session: sessions, Login: usecases.NewLogin(users, passwords, sessions), Hold: HoldExternalSignIn, Enrolment: ExternalEnrolment{}}, nil
}
func (b ExternalBridge) SignIn(ctx context.Context, id contracts.VerifiedExternalIdentity, p contracts.ExternalProviderPolicy) (contracts.ExternalSignIn, error) {
	s, e := b.service(ctx)
	if e != nil {
		return contracts.ExternalSignIn{}, e
	}
	return s.SignIn(ctx, id, p)
}
func (b ExternalBridge) Links(ctx context.Context, id uint) ([]contracts.ExternalLink, error) {
	s, e := b.service(ctx)
	if e != nil {
		return nil, e
	}
	return s.Links(ctx, id)
}
func (b ExternalBridge) Unlink(ctx context.Context, p, sub string) error {
	s, e := b.service(ctx)
	if e != nil {
		return e
	}
	return s.Unlink(ctx, p, sub)
}
func (b ExternalBridge) Roles(ctx context.Context) ([]contracts.ExternalRole, error) {
	s, e := b.service(ctx)
	if e != nil {
		return nil, e
	}
	roles, e := s.Roles(ctx)
	if e != nil {
		return nil, e
	}
	return externalRoleChoices(ctx, roles), nil
}

func externalRoleChoices(ctx context.Context, roles []domain.Role) []contracts.ExternalRole {
	choices := make([]contracts.ExternalRole, 0, len(roles))
	for _, role := range roles {
		choices = append(choices, contracts.ExternalRole{ID: role.ID, Name: labels.RoleName(ctx, role.Name, role.DisplayName)})
	}
	return choices
}
func (b ExternalBridge) ValidateRole(ctx context.Context, id uint) error {
	s, e := b.service(ctx)
	if e != nil {
		return e
	}
	return s.ValidateRole(ctx, id)
}
func (b ExternalBridge) Policy(ctx context.Context) (contracts.SSOPolicy, error) {
	return repositories.ExternalIdentities{}.Policy(ctx)
}
func (b ExternalBridge) ConfigurePolicy(ctx context.Context, p contracts.SSOPolicy, n int) error {
	s, e := b.service(ctx)
	if e != nil {
		return e
	}
	return s.ConfigurePolicy(ctx, p, n)
}
func (b ExternalBridge) CheckProviderDisable(ctx context.Context, n int) error {
	s, e := b.service(ctx)
	if e != nil {
		return e
	}
	return s.CheckProviderDisable(ctx, n)
}
func (b ExternalBridge) ExportLinks(ctx context.Context, id uint) ([]contracts.ExternalLink, error) {
	return repositories.ExternalIdentities{}.Links(ctx, id)
}
func (b ExternalBridge) EraseLinks(ctx context.Context, id uint) error {
	return repositories.ExternalIdentities{}.Erase(ctx, id)
}

func (b ExternalBridge) BreakGlassAccounts(ctx context.Context) ([]contracts.ExternalAccount, error) {
	s, e := b.service(ctx)
	if e != nil {
		return nil, e
	}
	return s.BreakGlassAccounts(ctx)
}
