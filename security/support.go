package security

import (
	"context"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/scope"
)

// Support sessions (M-SUPPORT): a landlord operator acts on a tenant host
// through a synthetic support identity in the reserved ID range. Access
// never stores it: the tenant guard holds the ID, and the Support module's
// SupportSessions port confirms on every read that its session is active,
// unexpired, for this tenant and still holds that identity. Without a
// Support module no support identity ever authenticates.

// supportIdentity reports whether id is the active support identity of the
// request's tenant session.
func supportIdentity(ctx context.Context, id uint) bool {
	actor, ok := currentSupport(ctx)
	return ok && actor.IdentityID == id
}

func currentSupport(ctx context.Context) (corecontracts.SupportActor, bool) {
	if scope.From(ctx).Tenant == 0 {
		return corecontracts.SupportActor{}, false
	}
	sessions, err := facades.Resolve[corecontracts.SupportSessions](corecontracts.SupportSessionsBinding)
	if err != nil {
		return corecontracts.SupportActor{}, false
	}
	return sessions.Current(ctx)
}

// SupportActors names a support identity after its operator; every other
// identity uses Inner. A human identity is read once per request or job
// attempt (the context's permissionset snapshot, PERF-F5); bearer, API and
// support identities are answered before it and never kept.
type SupportActors struct{ Inner corecontracts.WorkspaceActors }

var _ corecontracts.WorkspaceActors = SupportActors{}
var _ corecontracts.WorkspaceActorNames = SupportActors{}
var _ corecontracts.WorkspaceActorsByEmail = SupportActors{}

func (a SupportActors) Find(ctx context.Context, userID uint) (*corecontracts.WorkspaceActor, error) {
	if actor, handled, err := corehttp.BearerIdentity(ctx); handled {
		if err != nil {
			return nil, err
		}
		if actor.ID != userID {
			return nil, nil
		}
		return &corecontracts.WorkspaceActor{ID: actor.ID, Name: actor.Name}, nil
	}
	if !supportIdentity(ctx, userID) {
		if cache := permissionset.From(ctx); cache != nil {
			return cache.Actor(ctx, userID, a.Inner.Find)
		}
		return a.Inner.Find(ctx, userID)
	}
	actor, _ := currentSupport(ctx)
	return &corecontracts.WorkspaceActor{ID: userID, Name: actor.OperatorLabel}, nil
}

// Names answers like Find for every ID, with one batch for the human
// identities.
func (a SupportActors) Names(ctx context.Context, ids []uint) (map[uint]corecontracts.WorkspaceActorName, error) {
	out := map[uint]corecontracts.WorkspaceActorName{}
	if actor, handled, err := corehttp.BearerIdentity(ctx); handled {
		if err != nil {
			return out, err
		}
		for _, id := range ids {
			if id != 0 && id == actor.ID {
				out[id] = corecontracts.WorkspaceActorName{ID: actor.ID, Name: actor.Name}
			}
		}
		return out, nil
	}
	humans := make([]uint, 0, len(ids))
	support, supported := currentSupport(ctx)
	for _, id := range ids {
		switch {
		case id == 0:
		case supported && support.IdentityID == id:
			out[id] = corecontracts.WorkspaceActorName{ID: id, Name: support.OperatorLabel}
		default:
			humans = append(humans, id)
		}
	}
	if len(humans) == 0 {
		return out, nil
	}
	names, err := corecontracts.ActorNames(ctx, a.Inner, humans)
	for id, name := range names {
		out[id] = name
	}
	return out, err
}

func (a SupportActors) FindByEmail(ctx context.Context, email string) (*corecontracts.WorkspaceActor, error) {
	return a.Inner.FindByEmail(ctx, email)
}

// FindEachByEmail answers like FindByEmail for every address (PERF-F16b):
// one batch on Inner when it offers one, returning its error without a
// retry (core ActorsByEmail retries once per address), otherwise one
// FindByEmail per address.
func (a SupportActors) FindEachByEmail(ctx context.Context, emails []string) (map[string]corecontracts.WorkspaceActorName, error) {
	if batch, ok := a.Inner.(corecontracts.WorkspaceActorsByEmail); ok {
		out, err := batch.FindEachByEmail(ctx, emails)
		if out == nil {
			out = map[string]corecontracts.WorkspaceActorName{}
		}
		return out, err
	}
	return corecontracts.ActorsByEmail(ctx, a.Inner, emails)
}
