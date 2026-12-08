package mappers

import (
	coresecurity "github.com/gorazana/core/contracts/security"
	coredatabase "github.com/gorazana/core/database"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
	"time"
)

// MemberUserToDomain maps a tenant account without its grants.
func MemberUserToDomain(e entities.MemberUser) domain.User {
	return domain.User{
		Base:                   coredomain.Base{ID: e.ID, CreatedAt: e.CreatedAt, CreatedBy: e.CreatedBy, UpdatedAt: e.UpdatedAt, UpdatedBy: e.UpdatedBy},
		Name:                   e.Name,
		Email:                  e.Email,
		AvatarVersion:          e.AvatarVersion,
		PasswordHash:           e.Password,
		Status:                 status(e.Status),
		LastSignInAt:           e.LastSignInAt,
		EmailVerifiedAt:        e.EmailVerifiedAt,
		PasswordChangedAt:      e.PasswordChangedAt,
		PasswordChangeRequired: e.PasswordChangeRequired,
		TwoFactorAt:            e.MfaEnabledAt,
	}
}

// MemberUserToEntity maps a new tenant account; an empty status is active.
func MemberUserToEntity(tenant scope.TenantID, u domain.User, at time.Time) entities.MemberUser {
	return entities.MemberUser{Owned: coredatabase.Owned{TenantID: tenant}, ID: u.ID, Name: u.Name, Email: u.Email, Password: u.PasswordHash,
		PasswordChangeRequired: u.PasswordChangeRequired, Status: status(u.Status), CreatedAt: at, CreatedBy: u.CreatedBy, UpdatedAt: at, UpdatedBy: u.UpdatedBy}
}

func MemberRoleToDomain(e entities.MemberRole) domain.Role {
	return domain.Role{Base: coredomain.Base{ID: e.ID, CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt}, Name: e.Name, DisplayName: e.DisplayName, Description: e.Description}
}

func MemberRoleToEntity(tenant scope.TenantID, r domain.Role, at time.Time) entities.MemberRole {
	return entities.MemberRole{Owned: coredatabase.Owned{TenantID: tenant}, ID: r.ID, Name: r.Name, DisplayName: r.DisplayName, Description: r.Description, CreatedAt: at, UpdatedAt: at}
}

func MemberPermissionToDomain(e entities.MemberPermission) domain.Permission {
	return domain.Permission{Base: coredomain.Base{ID: e.ID, CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt}, Name: e.Name, Module: e.Module, Description: e.Description}
}

func MemberPermissionsToDomain(records []entities.MemberPermission) []domain.Permission {
	out := make([]domain.Permission, 0, len(records))
	for _, r := range records {
		out = append(out, MemberPermissionToDomain(r))
	}
	return out
}

func MemberPermissionToEntity(tenant scope.TenantID, id uint, owner string, d coresecurity.Permission, at time.Time) entities.MemberPermission {
	return entities.MemberPermission{Owned: coredatabase.Owned{TenantID: tenant}, ID: id, Name: d.Name, Module: owner, Description: d.Label, CreatedAt: at, UpdatedAt: at}
}
