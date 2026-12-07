package controllers

import (
	"context"
	"errors"

	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
)

// signedIn returns the account id of the request's signed-in actor, as
// core's core.identity stage resolved it (scope.Actor). A support actor is
// signed in but is no account of the tenant (ADR-23 R59.7.2): its id is 0,
// so no "which account" lookup reads the member whose id equals the
// operator's (see accountOf). corehttp.ErrUnauthenticated
// for the anonymous actor, joined with an Unavailable error when identity
// could not be resolved, so FailedResponse answers 503 and nobody is signed
// out (PERF-F2).
func signedIn(ctx context.Context) (uint, error) {
	if ctx == nil {
		return 0, corehttp.ErrUnauthenticated
	}
	if corehttp.Unavailable(ctx) {
		return 0, errors.Join(corehttp.ErrUnauthenticated, errs.New(errs.Unavailable, "core.service.unavailable", "core.errors.unavailable"))
	}
	actor := scope.From(ctx).Actor
	if actor.Kind == scope.Anonymous || actor.ID == 0 {
		return 0, corehttp.ErrUnauthenticated
	}
	return accountOf(ctx, uint(actor.ID)), nil
}

// accountOf is id, the actor in scope's id as core reports it (signedIn,
// the shell's actor), as an account of the realm: 0 for a support actor,
// whose id is an installation operator, never a tenant account.
func accountOf(ctx context.Context, id uint) uint {
	if scope.From(ctx).Actor.Kind == scope.Support {
		return 0
	}
	return id
}

// realmAccount is the account of the realm the request acts as, from
// scope.Actor.Account(): a User's id, a support session's OnBehalfOf (0 when
// it acts as no member), 0 for every other kind. Never the shell actor's id,
// which is 0 in a support session (ADR-23 R59.9).
func realmAccount(ctx context.Context) uint {
	account, _ := scope.From(ctx).Actor.Account()
	return uint(account)
}
