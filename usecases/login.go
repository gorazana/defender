package usecases

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrAccountInactive is reported only after the password matched, so it
	// never reveals whether an address has an account.
	ErrAccountInactive = errors.New("account is deactivated")
)

type LoginInput struct {
	Email    string
	Password string
}

type Login struct {
	users     contracts.UserRepository
	passwords contracts.PasswordHasher
	session   contracts.Session
	Policy    contracts.PasswordPolicy
}

func NewLogin(users contracts.UserRepository, passwords contracts.PasswordHasher, session contracts.Session) *Login {
	return &Login{users: users, passwords: passwords, session: session}
}

func (a *Login) Execute(ctx context.Context, input LoginInput) (*domain.User, error) {
	user, err := a.users.FindByEmail(ctx, strings.ToLower(strings.TrimSpace(input.Email)))
	if err != nil {
		if errors.Is(err, contracts.ErrUserNotFound) {
			a.passwords.Check(input.Password, "")
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}
	if !a.passwords.Check(input.Password, user.PasswordHash) {
		return nil, ErrInvalidCredentials
	}
	if !user.Active() {
		return nil, ErrAccountInactive
	}
	if a.Policy != nil {
		if err := a.Policy.PasswordAllowed(ctx, user.ID); err != nil {
			return nil, ErrInvalidCredentials
		}
	}
	a.upgradeHash(ctx, user, input.Password)
	if user.TwoFactorAt != nil {
		// The caller holds the sign-in until a code is entered.
		return user, ErrSecondFactorRequired
	}
	if err := a.Complete(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}

// upgradeHash re-hashes a verified password made under an older hashing
// configuration (for example raised bcrypt rounds or a move to argon2id). It
// runs before the session is stamped, so the signing-in browser carries the
// new hash's stamp. Failure never blocks the sign-in: the old hash stays valid
// and the upgrade is retried on the next sign-in.
func (a *Login) upgradeHash(ctx context.Context, user *domain.User, password string) {
	rehasher, ok := a.users.(contracts.PasswordRehasher)
	if !ok || !a.passwords.NeedsRehash(user.PasswordHash) {
		return
	}
	hash, err := a.passwords.Make(password)
	if err != nil {
		return
	}
	if err := rehasher.RehashPassword(ctx, user.ID, user.PasswordHash, hash); err != nil {
		return
	}
	user.PasswordHash = hash
}

// Complete signs a verified person in and records the sign-in.
func (a *Login) Complete(ctx context.Context, user *domain.User) error {
	if err := a.session.Login(ctx, user.ID); err != nil {
		return err
	}
	// The users port records sign-ins when its adapter supports the directory.
	if signIns, ok := a.users.(contracts.SignIns); ok {
		now := time.Now()
		if err := signIns.RecordSignIn(ctx, user.ID, now); err != nil {
			return err
		}
		user.LastSignInAt = &now
	}
	return nil
}

func (a *Login) Establish(ctx context.Context, user *domain.User) error {
	if a.Policy != nil {
		if err := a.Policy.PasswordAllowed(ctx, user.ID); err != nil {
			return ErrInvalidCredentials
		}
	}
	return a.session.Login(ctx, user.ID)
}

// Resume completes a sign-in held for its second step, re-checking that the
// account is still active.
func (a *Login) Resume(ctx context.Context, userID uint) (*domain.User, error) {
	if a.Policy != nil {
		if err := a.Policy.PasswordAllowed(ctx, userID); err != nil {
			return nil, ErrInvalidCredentials
		}
	}
	return a.ResumeExternal(ctx, userID)
}

// ResumeExternal completes an already held OIDC sign-in after its second factor.
func (a *Login) ResumeExternal(ctx context.Context, userID uint) (*domain.User, error) {
	user, err := a.users.FindByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !user.Active() {
		return nil, ErrAccountInactive
	}
	if err := a.Complete(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}
