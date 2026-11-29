package entities

import "time"

type Role struct {
	ID          uint   `gorm:"primaryKey"`
	Name        string `gorm:"uniqueIndex"`
	DisplayName string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Users       []User       `gorm:"many2many:role_user"`
	Permissions []Permission `gorm:"many2many:permission_role"`
}

type RoleUser struct {
	RoleID uint `gorm:"primaryKey"`
	UserID uint `gorm:"primaryKey"`
}

func (RoleUser) TableName() string { return "role_user" }
