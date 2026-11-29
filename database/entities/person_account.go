package entities

import (
	"time"

	coredatabase "github.com/gorazana/core/database"
)

// MemberPersonAccount is an account created for a Directory person through
// MemberAccounts, with the request it was created from.
type MemberPersonAccount struct {
	coredatabase.TenantColumn
	PersonID  string    `gorm:"column:person_id;primaryKey"`
	UserID    uint      `gorm:"column:user_id"`
	Email     string    `gorm:"column:email"`
	Name      string    `gorm:"column:name"`
	Locale    string    `gorm:"column:locale"`
	RoleKeys  string    `gorm:"column:role_keys"`
	CreatedBy uint      `gorm:"column:created_by"`
	CreatedAt time.Time `gorm:"column:created_at;autoCreateTime:false"`
}

func (MemberPersonAccount) TableName() string { return "access_person_accounts" }
