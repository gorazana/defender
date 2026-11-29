package mappers

import (
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
)

func UserToEntity(user *domain.User) *entities.User {
	return &entities.User{
		ID:           user.ID,
		Name:         user.Name,
		Email:        user.Email,
		Password:     user.PasswordHash,
		Status:       status(user.Status),
		LastSignInAt: user.LastSignInAt,
		// Only a generated temporary password sets the flag on creation.
		PasswordChangeRequired: user.PasswordChangeRequired,
		CreatedBy:              user.CreatedBy,
		CreatedAt:              user.CreatedAt,
		UpdatedBy:              user.UpdatedBy,
		UpdatedAt:              user.UpdatedAt,
	}
}

func UserToDomain(user *entities.User) *domain.User {
	if user == nil {
		return nil
	}

	return &domain.User{
		Base: coredomain.Base{
			ID:        user.ID,
			CreatedAt: user.CreatedAt,
			CreatedBy: user.CreatedBy,
			UpdatedAt: user.UpdatedAt,
			UpdatedBy: user.UpdatedBy,
		},
		Name:                   user.Name,
		Email:                  user.Email,
		AvatarVersion:          user.AvatarVersion,
		PasswordHash:           user.Password,
		Status:                 status(user.Status),
		LastSignInAt:           user.LastSignInAt,
		EmailVerifiedAt:        user.EmailVerifiedAt,
		PasswordChangedAt:      user.PasswordChangedAt,
		PasswordChangeRequired: user.PasswordChangeRequired,
		TwoFactorAt:            user.MfaEnabledAt,
		Roles:                  RolesToDomain(user.Roles),
		Permissions:            PermissionsToDomain(user.Permissions),
	}
}

// status defaults records written before account statuses existed to active.
func status(value string) string {
	if value == "" {
		return domain.StatusActive
	}
	return value
}
