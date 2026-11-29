package security

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
)

// humanChecker answers humans; it counts single and batch checks.
type humanChecker struct {
	allowed map[uint]bool
	singles []uint
	batches [][]uint
	err     error
}

func (h *humanChecker) Allows(_ context.Context, user uint, _ string) (bool, error) {
	h.singles = append(h.singles, user)
	return h.allowed[user], h.err
}

func (h *humanChecker) AllowsEach(_ context.Context, users []uint, _ string) (map[uint]bool, error) {
	h.batches = append(h.batches, slices.Clone(users))
	if h.err != nil {
		return nil, h.err
	}
	out := map[uint]bool{}
	for _, u := range users {
		out[u] = h.allowed[u]
	}
	return out, nil
}

// PERF-F15a: AllowsEach answers like Allows for humans (one batch), API
// identities (never) and support identities (the session's grant only).
// The bearer branch reuses Allows per user and needs a bearer request,
// which only core/http can install; it is exercised by the API feature tests.
func TestSupportCheckerAllowsEachMatchesAllows(t *testing.T) {
	support := corecontracts.SupportIdentityBase + 5
	other := corecontracts.SupportIdentityBase + 6
	api := uint((1 << 62) + (1 << 61))
	previous := foundation.App
	foundation.App = supportApp{sessions: fixedSupport{actor: corecontracts.SupportActor{IdentityID: support, Permissions: []string{"a.b.view"}}}}
	t.Cleanup(func() { foundation.App = previous })
	inner := &humanChecker{allowed: map[uint]bool{1: true, 3: true}}
	checker := SupportChecker{Inner: inner}
	ctx := scoped(1, context.Background())
	users := []uint{0, 1, 2, 3, api, support, other, 1}
	for _, permission := range []string{"a.b.view", "a.b.edit"} {
		inner.singles, inner.batches = nil, nil
		got, err := checker.AllowsEach(ctx, users, permission)
		if err != nil {
			t.Fatal(err)
		}
		if len(inner.batches) != 1 || !slices.Equal(inner.batches[0], []uint{1, 2, 3}) || len(inner.singles) != 0 {
			t.Fatalf("inner batches %v singles %v", inner.batches, inner.singles)
		}
		for _, id := range users[1:] {
			want, err := checker.Allows(ctx, id, permission)
			if err != nil || got[id] != want {
				t.Fatalf("user %d %s: AllowsEach %v, Allows %v %v", id, permission, got[id], want, err)
			}
		}
	}
	if got, _ := checker.AllowsEach(ctx, []uint{support}, "a.b.view"); !got[support] {
		t.Fatal("support identity lost its session grant")
	}
	// A failed batch is an error for the call, never false for everyone.
	// The inner batch's error comes back without a per-user retry here: the
	// caller's corecontracts.AllowsEach is the only layer that retries.
	inner.err = errors.New("down")
	inner.singles, inner.batches = nil, nil
	if _, err := checker.AllowsEach(ctx, []uint{1, 2}, "a.b.view"); err == nil {
		t.Fatal("inner error swallowed")
	}
	if len(inner.batches) != 1 || len(inner.singles) != 0 {
		t.Fatalf("failed batch: inner batches %v singles %v", inner.batches, inner.singles)
	}
	inner.singles, inner.batches = nil, nil
	if _, err := corecontracts.AllowsEach(ctx, checker, []uint{1, 2}, "a.b.view"); err == nil {
		t.Fatal("helper lost the error")
	}
	if len(inner.batches) != 1 || !slices.Equal(inner.singles, []uint{1, 2}) {
		t.Fatalf("helper retry: inner batches %v singles %v", inner.batches, inner.singles)
	}
}
