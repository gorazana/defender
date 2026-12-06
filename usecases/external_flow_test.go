package usecases_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/usecases"
)

type passwordPolicy struct {
	allowed uint
	failure error
}

func (p passwordPolicy) PasswordAllowed(_ context.Context, id uint) error {
	if p.failure != nil {
		return p.failure
	}
	if id != p.allowed {
		return contracts.ErrSSORequired
	}
	return nil
}
func TestRequiredSSOPasswordPathsFailClosed(t *testing.T) {
	for _, failure := range []error{nil, errors.New("policy store unavailable")} {
		user := existingUser()
		sess := &sessionPort{}
		users := newUserRepository(user)
		login := usecases.NewLogin(users, &passwordHasher{valid: true}, sess)
		login.Policy = passwordPolicy{allowed: user.ID + 1, failure: failure}
		if _, e := login.Execute(t.Context(), usecases.LoginInput{Email: user.Email, Password: "correct"}); !errors.Is(e, usecases.ErrInvalidCredentials) {
			t.Fatal(e)
		}
		if _, e := login.Resume(t.Context(), user.ID); !errors.Is(e, usecases.ErrInvalidCredentials) {
			t.Fatal(e)
		}
		if e := login.Establish(t.Context(), user); !errors.Is(e, usecases.ErrInvalidCredentials) {
			t.Fatal(e)
		}
		register := usecases.NewRegister(users, &passwordHasher{})
		register.Policy = login.Policy
		if _, e := register.Execute(t.Context(), usecases.RegisterInput{Email: "new@example.test"}); !errors.Is(e, usecases.ErrInvalidCredentials) {
			t.Fatal(e)
		}
		if sess.loginCalls != 0 {
			t.Fatal("session established despite required SSO")
		}
	}
	user := existingUser()
	sess := &sessionPort{}
	login := usecases.NewLogin(newUserRepository(user), &passwordHasher{valid: true}, sess)
	login.Policy = passwordPolicy{allowed: user.ID}
	if _, e := login.Execute(t.Context(), usecases.LoginInput{Email: user.Email, Password: "correct"}); e != nil || sess.loginCalls != 1 {
		t.Fatal(e)
	}
	now := time.Now()
	user.TwoFactorAt = &now
	if _, e := login.Execute(t.Context(), usecases.LoginInput{Email: user.Email, Password: "correct"}); !errors.Is(e, usecases.ErrSecondFactorRequired) || sess.loginCalls != 1 {
		t.Fatal("break-glass MFA bypass", e)
	}
}
