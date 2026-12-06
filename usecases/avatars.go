package usecases

import (
	"context"

	"github.com/google/uuid"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

type Avatars struct{ Store contracts.Avatars }

func (a Avatars) Get(ctx context.Context, userID uint, version string) (domain.Avatar, error) {
	if userID == 0 {
		return domain.Avatar{}, contracts.ErrUserNotFound
	}
	if version == "" {
		return domain.Avatar{}, domain.ErrAvatarNotFound
	}
	return a.Store.Avatar(ctx, userID, version)
}

func (a Avatars) Replace(ctx context.Context, userID uint, data []byte) error {
	if userID == 0 {
		return contracts.ErrUserNotFound
	}
	avatar, err := domain.PrepareAvatar(data)
	if err != nil {
		return err
	}
	version, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	avatar.Version = version.String()
	return a.Store.ReplaceAvatar(ctx, userID, avatar)
}

func (a Avatars) Remove(ctx context.Context, userID uint) error {
	if userID == 0 {
		return contracts.ErrUserNotFound
	}
	return a.Store.RemoveAvatar(ctx, userID)
}
