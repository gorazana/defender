package mappers

import (
	"encoding/base64"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
)

func AvatarToEntity(tenant scope.TenantID, user uint, avatar domain.Avatar) any {
	columns := entities.AccountAvatarColumns{UserID: user, Version: avatar.Version, MediaType: avatar.MediaType, Content: base64.StdEncoding.EncodeToString(avatar.Data)}
	if tenant == 0 {
		return &entities.AccountAvatar{AccountAvatarColumns: columns}
	}
	return &entities.MemberAccountAvatar{Owned: coredatabase.Owned{TenantID: tenant}, AccountAvatarColumns: columns}
}
func AvatarToDomain(row entities.AccountAvatarColumns) (domain.Avatar, error) {
	if len(row.Content) > base64.StdEncoding.EncodedLen(domain.MaxAvatarBytes) || (row.MediaType != "image/png" && row.MediaType != "image/jpeg") {
		return domain.Avatar{}, domain.ErrAvatarInvalid
	}
	data, err := base64.StdEncoding.DecodeString(row.Content)
	if err != nil {
		return domain.Avatar{}, domain.ErrAvatarInvalid
	}
	return domain.Avatar{Version: row.Version, MediaType: row.MediaType, Data: data}, nil
}
