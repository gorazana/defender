package contracts

import (
	"context"
	"github.com/gorazana/defender/domain"
)

// Avatars stores one private image per account in the trusted context's realm.
// Replace/remove atomically change both content and the user's avatar version.
type Avatars interface {
	Avatar(context.Context, uint, string) (domain.Avatar, error)
	ReplaceAvatar(context.Context, uint, domain.Avatar) error
	RemoveAvatar(context.Context, uint) error
}
