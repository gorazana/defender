package entities

import coredatabase "github.com/gorazana/core/database"

type AccountAvatarColumns struct {
	UserID    uint   `gorm:"column:user_id;primaryKey;autoIncrement:false"`
	Version   string `gorm:"column:version"`
	MediaType string `gorm:"column:media_type"`
	Content   string `gorm:"column:content_base64"`
}
type AccountAvatar struct{ AccountAvatarColumns }

func (AccountAvatar) TableName() string { return "account_avatars" }

type MemberAccountAvatar struct {
	coredatabase.TenantColumn
	AccountAvatarColumns
}

func (MemberAccountAvatar) TableName() string { return "member_account_avatars" }
