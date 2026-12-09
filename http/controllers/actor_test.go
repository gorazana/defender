package controllers

import (
	"context"
	"testing"

	"github.com/gorazana/core/kernel/scope"
)

// ADR-23 R59.9: the admin pages take the realm account from the actor in
// scope, never from the shell actor (whose id is 0 in a support session).
func TestRealmAccountComesFromTheActorInScope(t *testing.T) {
	for _, tc := range []struct {
		name  string
		actor scope.Actor
		want  uint
	}{
		{"user", scope.Actor{Kind: scope.User, ID: 5}, 5},
		{"support acting as no member", scope.Actor{Kind: scope.Support, ID: 7}, 0},
		{"support with OnBehalfOf set still gets 0", scope.Actor{Kind: scope.Support, ID: 7, OnBehalfOf: 9}, 0},
		{"service", scope.Actor{Kind: scope.Service, ID: 3}, 0},
		{"anonymous", scope.Actor{}, 0},
	} {
		ctx := scope.With(context.Background(), scope.Scope{Tenant: 1, Actor: tc.actor})
		if got := realmAccount(ctx); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}
