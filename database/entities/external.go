package entities

import coredatabase "github.com/gorazana/core/database"

type ExternalIdentity struct {
	ProviderID    string `gorm:"column:provider_id;primaryKey"`
	ProviderLabel string `gorm:"column:provider_label"`
	Subject       string `gorm:"column:subject;primaryKey"`
	UserID        uint   `gorm:"column:user_id"`
	CreatedAt     string `gorm:"column:created_at;autoCreateTime:false"`
}

func (ExternalIdentity) TableName() string { return "access_external_identities" }

type MemberExternalIdentity struct {
	coredatabase.TenantColumn
	ProviderID    string `gorm:"column:provider_id;primaryKey"`
	ProviderLabel string `gorm:"column:provider_label"`
	Subject       string `gorm:"column:subject;primaryKey"`
	UserID        uint   `gorm:"column:user_id"`
	CreatedAt     string `gorm:"column:created_at;autoCreateTime:false"`
}

func (MemberExternalIdentity) TableName() string { return "member_external_identities" }

type MemberSSOPolicy struct {
	coredatabase.TenantColumn
	Required         bool   `gorm:"column:required"`
	BreakGlassUserID uint   `gorm:"column:break_glass_user_id"`
	Revision         uint64 `gorm:"column:revision"`
}

func (MemberSSOPolicy) TableName() string { return "member_sso_policy" }
