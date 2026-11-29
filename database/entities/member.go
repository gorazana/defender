package entities

import (
	"time"

	coredatabase "github.com/gorazana/core/database"
)

// Tenant identity and grant tables (member_*), as Goravel ORM records; each
// declares its exact table. The
// two-step columns of member_users (mfa_secret, mfa_last_step) are not
// mapped: only the two-factor store reads or writes them, by column, so no
// account write can overwrite them.

type MemberUser struct {
	coredatabase.TenantColumn
	ID                uint       `gorm:"column:id;primaryKey;autoIncrement:false"`
	Name              string     `gorm:"column:name"`
	Email             string     `gorm:"column:email"`
	AvatarVersion     string     `gorm:"column:avatar_version;->"`
	Password          string     `gorm:"column:password"`
	Status            string     `gorm:"column:status"`
	LastSignInAt      *time.Time `gorm:"column:last_sign_in_at"`
	EmailVerifiedAt   *time.Time `gorm:"column:email_verified_at"`
	PasswordChangedAt *time.Time `gorm:"column:password_changed_at"`
	// PasswordChangeRequired holds a generated temporary password's owner
	// until they choose their own.
	PasswordChangeRequired bool       `gorm:"column:password_change_required"`
	MfaEnabledAt           *time.Time `gorm:"column:mfa_enabled_at"`
	CreatedAt              time.Time  `gorm:"column:created_at;autoCreateTime:false"`
	CreatedBy              *uint      `gorm:"column:created_by"`
	UpdatedAt              time.Time  `gorm:"column:updated_at;autoUpdateTime:false"`
	UpdatedBy              *uint      `gorm:"column:updated_by"`
}

type MemberRole struct {
	coredatabase.TenantColumn
	ID          uint      `gorm:"column:id;primaryKey;autoIncrement:false"`
	Name        string    `gorm:"column:name"`
	DisplayName string    `gorm:"column:display_name"`
	Description string    `gorm:"column:description"`
	CreatedAt   time.Time `gorm:"column:created_at;autoCreateTime:false"`
	UpdatedAt   time.Time `gorm:"column:updated_at;autoUpdateTime:false"`
}

type MemberPermission struct {
	coredatabase.TenantColumn
	ID          uint      `gorm:"column:id;primaryKey;autoIncrement:false"`
	Name        string    `gorm:"column:name"`
	Module      string    `gorm:"column:module"`
	Description string    `gorm:"column:description"`
	CreatedAt   time.Time `gorm:"column:created_at;autoCreateTime:false"`
	UpdatedAt   time.Time `gorm:"column:updated_at;autoUpdateTime:false"`
}

func (MemberUser) TableName() string       { return "member_users" }
func (MemberRole) TableName() string       { return "member_roles" }
func (MemberPermission) TableName() string { return "member_permissions" }

// Grant pivots.

type MemberRoleUser struct {
	coredatabase.TenantColumn
	RoleID uint `gorm:"column:role_id;primaryKey;autoIncrement:false"`
	UserID uint `gorm:"column:user_id;primaryKey;autoIncrement:false"`
}

type MemberPermissionRole struct {
	coredatabase.TenantColumn
	PermissionID uint `gorm:"column:permission_id;primaryKey;autoIncrement:false"`
	RoleID       uint `gorm:"column:role_id;primaryKey;autoIncrement:false"`
}

type MemberPermissionUser struct {
	coredatabase.TenantColumn
	PermissionID uint `gorm:"column:permission_id;primaryKey;autoIncrement:false"`
	UserID       uint `gorm:"column:user_id;primaryKey;autoIncrement:false"`
}

func (MemberRoleUser) TableName() string       { return "member_role_user" }
func (MemberPermissionRole) TableName() string { return "member_permission_role" }
func (MemberPermissionUser) TableName() string { return "member_permission_user" }
