package entities

import (
	"github.com/goravel/framework/contracts/database/factory"
	"github.com/gorazana/defender/database/factories"
	"time"
)

type User struct {
	ID                uint `gorm:"primaryKey"`
	Name              string
	Email             string `gorm:"uniqueIndex"`
	AvatarVersion     string `gorm:"column:avatar_version;->"`
	Password          string
	Status            string `gorm:"default:active"`
	LastSignInAt      *time.Time
	EmailVerifiedAt   *time.Time
	PasswordChangedAt *time.Time
	// PasswordChangeRequired holds a generated temporary password's owner
	// until they choose their own.
	PasswordChangeRequired bool
	MfaEnabledAt           *time.Time
	CreatedBy              *uint
	CreatedAt              time.Time
	UpdatedBy              *uint
	UpdatedAt              time.Time
	Roles                  []Role       `gorm:"many2many:role_user"`
	Permissions            []Permission `gorm:"many2many:permission_user"`
}

// Factory binds test-data defaults to the persistence entity, keeping the domain independent.
func (*User) Factory() factory.Factory {
	return &factories.UserFactory{}
}
