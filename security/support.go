package security

import (
	"context"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/scope"
)

// Support sessions (M-SUPPORT, ADR-23 R59.7.2, R59.7.3): a landlord operator
// acts on a tenant host as scope.Actor{Kind: Support, ID: operator,
// OnBehalfOf: 0}, where operator is the operator's installation account id.
// There is no synthetic identity and no account row: the Support module
// keeps the opaque session id under corecontracts.SupportSessionKey in the
// tenant host's session, and Identity.Authenticate recognises the request by
// that value, never by comparing account ids. Without a Support module a
// request naming a support session is unauthenticated (fail closed).

// supportActor reports whether the actor in scope is a support actor.
func supportActor(ctx context.Context) bool {
	return scope.From(ctx).Actor.Kind == scope.Support
}

func supportSessions(ctx context.Context) (corecontracts.SupportSessions, bool) {
	if scope.From(ctx).Tenant == 0 {
		return nil, false
	}
	sessions, err := facades.Resolve[corecontracts.SupportSessions](corecontracts.SupportSessionsBinding)
	if err != nil || sessions == nil {
		return nil, false
	}
	return sessions, true
}

// supportSession is the active session named by id in the tenant in scope.
func supportSession(ctx context.Context, id string) (corecontracts.SupportActor, bool) {
	sessions, ok := supportSessions(ctx)
	if !ok || id == "" {
		return corecontracts.SupportActor{}, false
	}
	actor, ok := sessions.Current(ctx, id)
	if !ok || actor.TenantID == 0 || scope.TenantID(actor.TenantID) != scope.From(ctx).Tenant {
		return corecontracts.SupportActor{}, false
	}
	return actor, true
}

// currentSupport is the active session of the support actor in scope.
func currentSupport(ctx context.Context) (corecontracts.SupportActor, bool) {
	actor := scope.From(ctx).Actor
	if actor.Kind != scope.Support || actor.ID == 0 {
		return corecontracts.SupportActor{}, false
	}
	sessions, ok := supportSessions(ctx)
	if !ok {
		return corecontracts.SupportActor{}, false
	}
	return sessions.Active(ctx, actor.ID)
}

// SupportActors names the support actor in scope after its operator (the
// shell asks for the actor itself); every account id uses Inner. Record ids
// are always accounts of the realm (scope.Actor.Account), so Names never
// renames one. A human identity is read once per request or job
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
	if actor := scope.From(ctx).Actor; actor.Kind != scope.Support || uint(actor.ID) != userID {
		if cache := permissionset.From(ctx); cache != nil {
			return cache.Actor(ctx, userID, a.Inner.Find)
		}
		return a.Inner.Find(ctx, userID)
	}
	support, ok := currentSupport(ctx)
	if !ok {
		return nil, nil
	}
	return &corecontracts.WorkspaceActor{ID: userID, Name: support.OperatorLabel}, nil
}

// Names answers like Inner's Find for every account id, with one batch.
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
	for _, id := range ids {
		if id != 0 {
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
