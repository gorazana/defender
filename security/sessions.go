package security

import (
	"context"
	"errors"

	contractshttp "github.com/goravel/framework/contracts/http"
	frameworksession "github.com/goravel/framework/session"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
)

// landlordGuard is the configured central session guard.
const landlordGuard = "user"

// Sessions adapts Goravel's user guard to the application's session port.
// It retains no request state and can be shared safely by the container.
type Sessions struct{}

var _ contracts.Session = (*Sessions)(nil)

func (*Sessions) Login(ctx context.Context, userID uint) error {
	if corecontracts.IdentityKindOf(userID) != corecontracts.IdentityHuman {
		return contracts.ErrUserNotFound
	}
	if _, ok := corecontracts.TenantScopeFrom(ctx); ok {
		return (&MemberSessions{}).Login(ctx, userID)
	}
	request, err := sessionRequest(ctx)
	if err != nil {
		return err
	}
	if userID == 0 {
		return contracts.ErrUserNotFound
	}
	active, hash, err := repositories.NewUsers().Credential(request, userID)
	if err != nil {
		return err
	}
	if !active {
		return contracts.ErrUserNotFound
	}
	// LoginUsingID regenerates the session ID and rotates the CSRF token.
	if _, err = facades.Auth(request).Guard(landlordGuard).LoginUsingID(userID); err != nil {
		return err
	}
	if err := rememberCredential(request, landlordGuard, userID, hash); err != nil {
		return err
	}
	return openDevice(request, landlordGuard, userID)
}

func (*Sessions) UserID(ctx context.Context) (uint, error) {
	if actor, handled, err := corehttp.BearerIdentity(ctx); handled {
		if err != nil {
			return 0, err
		}
		return actor.ID, nil
	}
	if _, ok := corecontracts.TenantScopeFrom(ctx); ok {
		return (&MemberSessions{}).UserID(ctx)
	}
	request, err := sessionRequest(ctx)
	if err != nil {
		return 0, err
	}
	raw, err := guardID(request, landlordGuard)
	if err != nil {
		return 0, contracts.ErrUserNotFound
	}
	if id, hit, err := cachedIdentity(request, landlordGuard, raw); hit {
		return id, err
	}
	id, err := parseGuardID(raw)
	if err != nil || corecontracts.IdentityKindOf(id) != corecontracts.IdentityHuman {
		return 0, contracts.ErrUserNotFound
	}
	// Guard.ID only reads the session value; confirm the persisted account is
	// still active and its password unchanged since this session signed in.
	return validateSession(request, landlordGuard, raw, id,
		func() (bool, string, error) { return landlordCredential(request, id) },
		func() (bool, error) { return deviceOpen(request, landlordGuard, id) })
}

// guardID reads the guard's session value (a seam for tests).
var guardID = func(request contractshttp.Context, guard string) (string, error) {
	return facades.Auth(request).Guard(guard).ID()
}

// landlordCredential reads a landlord account's state (a seam for tests).
var landlordCredential = func(request contractshttp.Context, id uint) (bool, string, error) {
	return repositories.NewUsers().Credential(request, id)
}

func (*Sessions) Logout(ctx context.Context) error {
	if _, ok := corecontracts.TenantScopeFrom(ctx); ok {
		return (&MemberSessions{}).Logout(ctx)
	}
	request, err := sessionRequest(ctx)
	if err != nil {
		return err
	}
	if raw, err := facades.Auth(request).Guard(landlordGuard).ID(); err == nil {
		if id, err := parseGuardID(raw); err == nil {
			closeDevice(request, landlordGuard, id)
		}
	}
	if err := facades.Auth(request).Guard(landlordGuard).Logout(); err != nil {
		return err
	}
	// Preserve full logout invalidation, CSRF rotation and the renewed cookie.
	forgetValidated(request, landlordGuard)
	session := request.Request().Session()
	if err := session.Invalidate(); err != nil {
		return err
	}
	if err := session.Regenerate(); err != nil {
		return err
	}
	frameworksession.WriteCookie(request, session)
	return nil
}

func sessionRequest(ctx context.Context) (contractshttp.Context, error) {
	request, ok := ctx.(contractshttp.Context)
	if !ok || request == nil || !request.Request().HasSession() {
		return nil, errors.New("an HTTP request with an initialized session is required")
	}
	return request, nil
}
