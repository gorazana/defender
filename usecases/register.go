package usecases

import (
	"context"
	"errors"
	"strings"

	coredomain "github.com/gorazana/core/domain"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

var ErrEmailAlreadyRegistered = errors.New("email already registered")

type RegisterInput struct {
	Name     string
	Email    string
	Password string
}

type Register struct {
	users     contracts.UserRepository
	passwords contracts.PasswordHasher
	Policy    contracts.PasswordPolicy
}

func NewRegister(users contracts.UserRepository, passwords contracts.PasswordHasher) *Register {
	return &Register{users: users, passwords: passwords}
}

func (a *Register) Execute(ctx context.Context, input RegisterInput) (*domain.User, error) {
	if a.Policy != nil {
		if err := a.Policy.PasswordAllowed(ctx, 0); err != nil {
			return nil, ErrInvalidCredentials
		}
	}
	input.Name = coredomain.CleanName(input.Name)
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))

	// SEC-015: hash before looking the address up, so an address that is
	// already registered costs the same password work as a new one.
	password, err := a.passwords.Make(input.Password)
	if err != nil {
		return nil, err
	}

	exists, err := a.users.EmailExists(ctx, input.Email)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrEmailAlreadyRegistered
	}

	user := &domain.User{
		Name:         input.Name,
		Email:        input.Email,
		PasswordHash: password,
	}
	if err := a.users.Create(ctx, user); err != nil {
		return nil, err
	}

	return user, nil
}
