package repositories

import (
	"context"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

type Users struct{}

var _ contracts.UserRepository = (*Users)(nil)

func NewUsers() *Users {
	return &Users{}
}

func (r *Users) EmailExists(ctx context.Context, email string) (bool, error) {
	return facades.Orm().WithContext(persistenceContext(ctx)).Query().Model(&entities.User{}).Where("email = ?", email).Exists()
}

func (r *Users) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	var users []entities.User
	if err := facades.Orm().WithContext(persistenceContext(ctx)).Query().With("Roles.Permissions").With("Permissions").Where("email = ?", email).Limit(1).Get(&users); err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, contracts.ErrUserNotFound
	}

	return mappers.UserToDomain(&users[0]), nil
}

func (r *Users) FindByID(ctx context.Context, id uint) (*domain.User, error) {
	var users []entities.User
	if err := facades.Orm().WithContext(persistenceContext(ctx)).Query().With("Roles.Permissions").With("Permissions").Where("id = ?", id).Limit(1).Get(&users); err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, contracts.ErrUserNotFound
	}

	return mappers.UserToDomain(&users[0]), nil
}

func (r *Users) Create(ctx context.Context, user *domain.User) error {
	defer grantsChanged(ctx)
	entity := mappers.UserToEntity(user)
	if err := facades.Orm().WithContext(persistenceContext(ctx)).Query().Create(entity); err != nil {
		return err
	}

	user.Base.ID = entity.ID
	user.Base.CreatedAt = entity.CreatedAt
	user.Base.UpdatedAt = entity.UpdatedAt
	return nil
}

// Credential returns only what session validation needs: whether the account
// may hold a session and its current password hash. Callers must never
// expose either value.
func (r *Users) Credential(ctx context.Context, id uint) (active bool, passwordHash string, err error) {
	var users []entities.User
	if err := facades.Orm().WithContext(persistenceContext(ctx)).Query().Select("id", "status", "password").Where("id = ?", id).Limit(1).Get(&users); err != nil {
		return false, "", err
	}
	if len(users) == 0 {
		return false, "", contracts.ErrUserNotFound
	}
	user := domain.User{Status: users[0].Status}
	return user.Active(), users[0].Password, nil
}
