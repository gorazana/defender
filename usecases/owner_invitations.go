package usecases

import (
	"context"
	"errors"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/domain"
)

type OwnerInvitationInput struct{ Name, Email string }

// OwnerInvitations creates an invited owner or resends an outstanding invite.
// It resolves delivery and the tenant destination before creating any account.
// The caller retains the tenant's exclusive operation lock throughout.
type OwnerInvitations struct {
	Owners interface {
		Owner(context.Context) (*domain.User, error)
		CreateInvited(context.Context, OwnerInvitationInput) (*domain.User, error)
	}
	Invitations interface {
		Invite(context.Context, *domain.User, Compose) error
	}
	Ready   func(context.Context) bool
	URL     func(context.Context, string) (string, error)
	Compose func(base string) Compose
}

func (o OwnerInvitations) Execute(ctx context.Context, input OwnerInvitationInput) (uint, error) {
	if o.Ready == nil || !o.Ready(ctx) {
		return 0, corecontracts.ErrMailDeliveryUnavailable
	}
	base, err := o.URL(ctx, "/invitation/")
	if err != nil {
		return 0, err
	}
	owner, err := o.Owners.Owner(ctx)
	if errors.Is(err, corecontracts.ErrTenantOwnerMissing) {
		owner, err = o.Owners.CreateInvited(ctx, input)
	}
	if err != nil {
		return 0, err
	}
	if owner.Status != domain.StatusInvited {
		return owner.ID, corecontracts.ErrTenantOwnerExists
	}
	err = o.Invitations.Invite(ctx, owner, o.Compose(base))
	if errors.Is(err, ErrTooManyRequests) {
		err = corecontracts.ErrTenantOwnerInvitationLimited
	}
	return owner.ID, err
}
