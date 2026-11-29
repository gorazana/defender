package security

import (
	"context"
	"errors"
	"fmt"
	frameworkauth "github.com/goravel/framework/auth"
	contractauth "github.com/goravel/framework/contracts/auth"
	contractshttp "github.com/goravel/framework/contracts/http"
	frameworksession "github.com/goravel/framework/session"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"strconv"
)

// RegisterMemberGuard registers Goravel's provider/guard factories. Each factory
// resolves the request's trusted scope; no scoped adapter survives its request.
func RegisterMemberGuard(auth contractauth.Auth) {
	auth.Provider("tenant", func(ctx contractshttp.Context) (contractauth.UserProvider, error) {
		users, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			return nil, err
		}
		return &MemberUserProvider{Users: users, Context: ctx}, nil
	})
	auth.Extend("tenant-session", func(ctx contractshttp.Context, _ string, p contractauth.UserProvider) (contractauth.GuardDriver, error) {
		scope, ok := corecontracts.TenantScopeFrom(ctx)
		if !ok {
			return nil, errors.New("tenant guard requires tenant scope")
		}
		return frameworkauth.NewSessionGuard(ctx, fmt.Sprintf("tenant_%d", scope.TenantID), p) // see tenantGuardName
	})
}

// MemberUserProvider supports native Guard.User using framework-independent users.
// Goravel's UserProvider methods take no context, so the provider keeps the
// request context it was created for; it never outlives that request.
type MemberUserProvider struct {
	Users   contracts.UserRepository
	Context context.Context
}

var _ contractauth.UserProvider = (*MemberUserProvider)(nil)

func (p *MemberUserProvider) GetID(user any) (any, error) {
	var id uint
	switch u := user.(type) {
	case *domain.User:
		if u != nil {
			id = u.ID
		}
	case domain.User:
		id = u.ID
	default:
		return nil, errors.New("tenant guard expects an auth domain user")
	}
	if corecontracts.IdentityKindOf(id) != corecontracts.IdentityHuman {
		return nil, contracts.ErrUserNotFound
	}
	if _, err := p.Users.FindByID(p.Context, id); err != nil {
		return nil, err
	}
	return id, nil
}
func (p *MemberUserProvider) RetriveByID(target any, id any) error {
	out, ok := target.(*domain.User)
	if !ok || out == nil {
		return errors.New("tenant guard requires *domain.User")
	}
	n, err := strconv.ParseUint(fmt.Sprint(id), 10, strconv.IntSize)
	if err != nil || corecontracts.IdentityKindOf(uint(n)) != corecontracts.IdentityHuman {
		return contracts.ErrUserNotFound
	}
	user, err := p.Users.FindByID(p.Context, uint(n))
	if err != nil {
		return err
	}
	*out = *user
	return nil
}

// MemberSessions validates persisted identity on every read. Session guard ID()
// alone only reads a string and does not consult its user provider in v1.18.
type MemberSessions struct{}

var _ contracts.Session = (*MemberSessions)(nil)

func (s *MemberSessions) Login(ctx context.Context, id uint) error {
	if corecontracts.IdentityKindOf(id) != corecontracts.IdentityHuman {
		return contracts.ErrUserNotFound
	}
	request, err := sessionRequest(ctx)
	if err != nil {
		return err
	}
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return err
	}
	user, err := users.FindByID(ctx, id)
	if err != nil {
		return err
	}
	if !user.Active() {
		return contracts.ErrUserNotFound
	}
	guard, err := tenantGuardName(ctx)
	if err != nil {
		return err
	}
	// LoginUsingID regenerates the session ID and rotates the CSRF token.
	if _, err = facades.Auth(request).Guard("tenant").LoginUsingID(id); err != nil {
		return err
	}
	if err := rememberCredential(request, guard, id, user.PasswordHash); err != nil {
		return err
	}
	return openDevice(request, guard, id)
}
func (s *MemberSessions) UserID(ctx context.Context) (uint, error) {
	if actor, handled, err := corehttp.BearerIdentity(ctx); handled {
		if err != nil {
			return 0, err
		}
		return actor.ID, nil
	}
	request, err := sessionRequest(ctx)
	if err != nil {
		return 0, err
	}
	name, err := tenantGuardName(ctx)
	if err != nil {
		return 0, contracts.ErrUserNotFound
	}
	raw, err := guardID(request, "tenant")
	if err != nil {
		return 0, contracts.ErrUserNotFound
	}
	if id, hit, err := cachedIdentity(request, name, raw); hit {
		return id, err
	}
	id, err := parseGuardID(raw)
	if err != nil {
		return 0, err
	}
	if kind := corecontracts.IdentityKindOf(id); kind == corecontracts.IdentityService || kind == corecontracts.IdentityUnknown {
		return 0, contracts.ErrUserNotFound
	}
	if corecontracts.IsSupportIdentity(id) {
		// A support identity has no account: only its active support
		// session authenticates it, rechecked on every request (support.go).
		if !supportIdentity(ctx, id) {
			return 0, contracts.ErrUserNotFound
		}
		return id, nil
	}
	credential, err := memberCredential(ctx)
	if err != nil {
		return 0, storeFailure(request, name, raw, err)
	}
	// One tenant-scoped row: the account exists in this tenant, is active, and
	// its password is unchanged since this session signed in.
	return validateSession(request, name, raw, id,
		func() (bool, string, error) { return credential(id) },
		func() (bool, error) { return deviceOpen(request, name, id) })
}

// memberCredential opens the tenant's member store and returns its account
// state lookup (a seam for tests).
var memberCredential = func(ctx context.Context) (func(uint) (bool, string, error), error) {
	users, _, _, _, err := repositories.NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	return func(id uint) (bool, string, error) { return users.Credential(ctx, id) }, nil
}

// tenantGuardName matches the per-tenant session guard registered above.
func tenantGuardName(ctx context.Context) (string, error) {
	scope, ok := corecontracts.TenantScopeFrom(ctx)
	if !ok {
		return "", contracts.ErrUserNotFound
	}
	return fmt.Sprintf("tenant_%d", scope.TenantID), nil
}
func (s *MemberSessions) Logout(ctx context.Context) error {
	request, err := sessionRequest(ctx)
	if err != nil {
		return err
	}
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return contracts.ErrUserNotFound
	}
	name, nameErr := tenantGuardName(ctx)
	if raw, err := facades.Auth(request).Guard("tenant").ID(); err == nil && nameErr == nil {
		if id, err := parseGuardID(raw); err == nil {
			closeDevice(request, name, id)
		}
	}
	if err = facades.Auth(request).Guard("tenant").Logout(); err != nil {
		return err
	}
	if nameErr == nil {
		forgetValidated(request, name)
	}
	session := request.Request().Session()
	if err = session.Invalidate(); err != nil {
		return err
	}
	if err = session.Regenerate(); err != nil {
		return err
	}
	frameworksession.WriteCookie(request, session)
	return nil
}
