package entities

import "time"

type Permission struct {
	ID          uint   `gorm:"primaryKey"`
	Name        string `gorm:"uniqueIndex"`
	Module      string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Roles       []Role `gorm:"many2many:permission_role"`
	Users       []User `gorm:"many2many:permission_user"`
}

type PermissionRole struct {
	PermissionID uint `gorm:"primaryKey"`
	RoleID       uint `gorm:"primaryKey"`
}

func (PermissionRole) TableName() string { return "permission_role" }

type PermissionUser struct {
	PermissionID uint `gorm:"primaryKey"`
	UserID       uint `gorm:"primaryKey"`
}

func (PermissionUser) TableName() string { return "permission_user" }
