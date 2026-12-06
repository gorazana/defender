package controllers

import (
	"context"
	"errors"

	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
)

// signedIn returns the id of the request's signed-in actor, as core's
// core.identity stage resolved it (scope.Actor): corehttp.ErrUnauthenticated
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
	return uint(actor.ID), nil
}
