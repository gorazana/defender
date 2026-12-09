package entities

import (
	"time"

	coredatabase "github.com/gorazana/core/database"
)

// Account tokens and the session index exist in both realms with the same
// columns: landlord account_* tables and the tenant's member_account_*
// tables (which add tenant_id). Times are UTC milliseconds.

type AccountTokenColumns struct {
	ID        string `gorm:"column:id;primaryKey"`
	UserID    uint   `gorm:"column:user_id"`
	Purpose   string `gorm:"column:purpose"`
	Email     string `gorm:"column:email"`
	TokenHash string `gorm:"column:token_hash"`
	ExpiresAt int64  `gorm:"column:expires_at"`
	UsedAt    *int64 `gorm:"column:used_at"`
	CreatedAt int64  `gorm:"column:created_at;autoCreateTime:false"`
	Mailed    bool   `gorm:"column:mailed"`
}

type AccountToken struct {
	AccountTokenColumns
}

func (AccountToken) TableName() string { return "account_tokens" }

type MemberAccountToken struct {
	coredatabase.Owned
	AccountTokenColumns
}

func (MemberAccountToken) TableName() string { return "member_account_tokens" }

type AccountSessionColumns struct {
	ID          string  `gorm:"column:id;primaryKey"`
	UserID      uint    `gorm:"column:user_id"`
	Device      string  `gorm:"column:device"`
	Address     string  `gorm:"column:address"`
	CreatedAt   int64   `gorm:"column:created_at;autoCreateTime:false"`
	LastSeenAt  int64   `gorm:"column:last_seen_at"`
	EndedAt     *int64  `gorm:"column:ended_at"`
	EndedReason *string `gorm:"column:ended_reason"`
}

type AccountSession struct {
	AccountSessionColumns
}

func (AccountSession) TableName() string { return "account_sessions" }

type MemberAccountSession struct {
	coredatabase.Owned
	AccountSessionColumns
}

func (MemberAccountSession) TableName() string { return "member_account_sessions" }

// AccountTwoFactor is the two-step projection of users / member_users.
type AccountTwoFactor struct {
	MfaSecret    *string    `gorm:"column:mfa_secret"`
	MfaEnabledAt *time.Time `gorm:"column:mfa_enabled_at"`
	MfaLastStep  *int64     `gorm:"column:mfa_last_step"`
}
