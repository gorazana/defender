package repositories

import (
	"context"

	contractsorm "github.com/goravel/framework/contracts/database/orm"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

var _ contracts.Avatars = AccountStore{}

func (r accountRealm) avatars() contractsorm.Query {
	if r.scoped {
		return r.tenant.Query().Model(&entities.MemberAccountAvatar{})
	}
	return r.landlord.Model(&entities.AccountAvatar{})
}

func (s AccountStore) Avatar(ctx context.Context, userID uint, version string) (domain.Avatar, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return domain.Avatar{}, err
	}
	var rows []entities.AccountAvatarColumns
	if err := r.avatars().Where("user_id = ? AND version = ?", userID, version).Limit(1).Find(&rows); err != nil {
		return domain.Avatar{}, err
	}
	if len(rows) == 0 {
		return domain.Avatar{}, domain.ErrAvatarNotFound
	}
	return mappers.AvatarToDomain(rows[0])
}

func (s AccountStore) ReplaceAvatar(ctx context.Context, userID uint, avatar domain.Avatar) error {
	r, err := s.realm(ctx)
	if err != nil {
		return err
	}
	return r.replaceAvatar(userID, &avatar)
}

func (s AccountStore) RemoveAvatar(ctx context.Context, userID uint) error {
	r, err := s.realm(ctx)
	if err != nil {
		return err
	}
	return r.replaceAvatar(userID, nil)
}

func (r accountRealm) replaceAvatar(userID uint, avatar *domain.Avatar) error {
	version := ""
	if avatar != nil {
		version = avatar.Version
	}
	return r.transaction(func(tx accountRealm) error {
		// Updating first serializes concurrent replacements/removals on both
		// PostgreSQL and SQLite, and refuses a deleted/deactivated account.
		result, err := tx.users().Where("id = ? AND (status = ? OR status = ? OR status IS NULL)", userID, domain.StatusActive, "").Update("avatar_version", version)
		if err != nil {
			return err
		}
		if result.RowsAffected == 0 {
			return contracts.ErrUserNotFound
		}
		if _, err := tx.avatars().Where("user_id = ?", userID).Delete(); err != nil {
			return err
		}
		if avatar == nil {
			return nil
		}
		return tx.create(mappers.AvatarToEntity(tx.tenantID(), userID, *avatar))
	})
}
