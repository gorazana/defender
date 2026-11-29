package usecases

import (
	"context"
	"errors"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

type CurrentUser struct {
	users   contracts.UserRepository
	session contracts.Session
}

func NewCurrentUser(users contracts.UserRepository, session contracts.Session) *CurrentUser {
	return &CurrentUser{users: users, session: session}
}

func (u *CurrentUser) Execute(ctx context.Context) (*domain.User, error) {
	id, err := u.session.UserID(ctx)
	if err != nil {
		return nil, err
	}
	if id == 0 {
		return nil, contracts.ErrUserNotFound
	}

	user, err := u.users.FindByID(ctx, id)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return nil, contracts.ErrUserNotFound
	}
	// A deactivated account keeps no usable session.
	if err == nil && !user.Active() {
		return nil, contracts.ErrUserNotFound
	}

	return user, err
}
