package usecases

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"testing"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

type avatarMemory struct {
	user  uint
	value domain.Avatar
	calls int
}

func (m *avatarMemory) Avatar(_ context.Context, user uint, version string) (domain.Avatar, error) {
	if m.user != user || m.value.Version != version {
		return domain.Avatar{}, domain.ErrAvatarNotFound
	}
	return m.value, nil
}
func (m *avatarMemory) ReplaceAvatar(_ context.Context, user uint, value domain.Avatar) error {
	m.user, m.value = user, value
	m.calls++
	return nil
}
func (m *avatarMemory) RemoveAvatar(_ context.Context, user uint) error {
	m.user = user
	m.value = domain.Avatar{}
	m.calls++
	return nil
}

func TestAvatarsValidateBeforeStorageAndVersionEveryReplacement(t *testing.T) {
	store := &avatarMemory{}
	service := Avatars{Store: store}
	ctx := t.Context()
	if err := service.Replace(ctx, 0, nil); !errors.Is(err, contracts.ErrUserNotFound) {
		t.Fatalf("anonymous upload: %v", err)
	}
	if err := service.Replace(ctx, 7, []byte("not an image")); !errors.Is(err, domain.ErrAvatarInvalid) {
		t.Fatalf("invalid upload: %v", err)
	}
	if store.calls != 0 {
		t.Fatal("invalid input reached storage")
	}
	var imageData bytes.Buffer
	if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	if err := service.Replace(ctx, 7, imageData.Bytes()); err != nil {
		t.Fatal(err)
	}
	first := store.value.Version
	if first == "" || store.user != 7 {
		t.Fatal("the explicit account/version was lost")
	}
	if _, err := service.Get(ctx, 8, first); !errors.Is(err, domain.ErrAvatarNotFound) {
		t.Fatal("another account read the image")
	}
	if err := service.Replace(ctx, 7, imageData.Bytes()); err != nil {
		t.Fatal(err)
	}
	if first == store.value.Version {
		t.Fatal("replacement reused its URL")
	}
	if err := service.Remove(ctx, 0); !errors.Is(err, contracts.ErrUserNotFound) {
		t.Fatal("anonymous removal allowed")
	}
	if err := service.Remove(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Get(ctx, 7, first); !errors.Is(err, domain.ErrAvatarNotFound) {
		t.Fatal("removed image remained readable")
	}
}
