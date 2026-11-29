package usecases_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

type enrolmentAuthorization struct {
	available bool
	consumed  int
}

func (a *enrolmentAuthorization) Remember(context.Context, *domain.User) error { return nil }
func (a *enrolmentAuthorization) Available(context.Context, *domain.User) bool { return a.available }
func (a *enrolmentAuthorization) Consume(context.Context, *domain.User) bool {
	a.consumed++
	if !a.available {
		return false
	}
	a.available = false
	return true
}

func TestInitialExternalEnrolmentCannotAuthorizePasswordAccountsOrManagement(t *testing.T) {
	ctx := context.Background()
	user := existingUser()
	passwords := &passwordHasher{}
	proof := &enrolmentAuthorization{available: true}
	factor := usecases.TwoFactor{Users: newUserRepository(user), Passwords: passwords, Enrolment: proof}
	if _, err := factor.Begin(ctx, user.ID, ""); !errors.Is(err, usecases.ErrInvalidCredentials) || proof.consumed != 0 {
		t.Fatal("ordinary password bypass", err)
	}
	passwords.valid = true
	if _, err := factor.Begin(ctx, user.ID, "correct"); err != nil || proof.consumed != 0 {
		t.Fatal("ordinary password rejected", err)
	}
	user.PasswordHash = "!external-only"
	passwords.valid = false
	if _, err := factor.Begin(ctx, user.ID, ""); err != nil || proof.consumed != 1 {
		t.Fatal("fresh external proof", err)
	}
	if _, err := factor.Begin(ctx, user.ID, ""); !errors.Is(err, usecases.ErrInvalidCredentials) {
		t.Fatal("proof replay", err)
	}
	// Even an available proof cannot authorize recovery-code replacement/disable.
	proof.available = true
	if _, err := factor.NewCodes(ctx, user.ID, ""); !errors.Is(err, usecases.ErrInvalidCredentials) {
		t.Fatal("management bypass", err)
	}
	if err := factor.Disable(ctx, user.ID, "", false); !errors.Is(err, usecases.ErrInvalidCredentials) {
		t.Fatal("disable bypass", err)
	}
	now := time.Now()
	user.TwoFactorAt = &now
	if _, err := factor.Begin(ctx, user.ID, ""); !errors.Is(err, usecases.ErrTwoFactorEnabled) {
		t.Fatal("enrolled account bootstrap", err)
	}
	user.TwoFactorAt = nil
	factor.Enrolment = nil
	if _, err := factor.Begin(ctx, user.ID, ""); !errors.Is(err, usecases.ErrInvalidCredentials) {
		t.Fatal("missing proof", err)
	}
}
