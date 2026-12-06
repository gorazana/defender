package usecases_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/usecases"
)

type cancellingSessions struct {
	*memorySessions
	cancel context.CancelFunc
	realm  uint
}

func (s *cancellingSessions) ExpireIdle(ctx context.Context, idleBefore, now time.Time, limit int) (int, error) {
	n, err := s.memorySessions.ExpireIdle(ctx, idleBefore, now, limit)
	if realmOf(ctx) == s.realm {
		s.cancel()
	}
	return n, err
}

func TestSessionPrunerCancellationStopsBetweenBoundedStatements(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &cancellingSessions{memorySessions: &memorySessions{realms: map[uint][]contracts.AccountSession{0: sessionSet("p"), 7: sessionSet("a")}}, cancel: cancel}
	operations := &fakeOperations{ids: []uint{7}, held: map[uint]bool{}}
	pruner := usecases.SessionPruner{Store: store, Tenants: operations, Idle: 2 * time.Hour, Batch: 1, Now: func() time.Time { return pruneNow }}
	result, err := pruner.Prune(ctx)
	if !errors.Is(err, context.Canceled) || result.Expired != 1 || result.Purged != 0 || result.Truncated {
		t.Fatalf("cancelled batch lost its completed count or cause: %+v, %v", result, err)
	}
	if !slices.Equal(store.calls, []string{"expire"}) || len(operations.entered) != 0 {
		t.Fatalf("cancelled run continued pruning: calls=%v, entered=%v", store.calls, operations.entered)
	}
	if got := ids(store.realms[7], true); !slices.Equal(got, []string{"a-active", "a-edge", "a-idle", "a-idle-old"}) {
		t.Fatalf("cancelled run changed an unentered tenant: %v", got)
	}
}

func TestSessionPrunerCancellationReleasesTenantBeforeStopping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &cancellingSessions{memorySessions: &memorySessions{realms: map[uint][]contracts.AccountSession{7: sessionSet("a"), 9: sessionSet("b")}}, cancel: cancel, realm: 7}
	operations := &fakeOperations{ids: []uint{7, 9}, held: map[uint]bool{}}
	pruner := usecases.SessionPruner{Store: store, Tenants: operations, Idle: 2 * time.Hour, Now: func() time.Time { return pruneNow }}
	result, err := pruner.Prune(ctx)
	if !errors.Is(err, context.Canceled) || result.Expired != 2 || result.Purged != 0 || result.Tenants != 0 {
		t.Fatalf("tenant cancellation lost its completed count or cause: %+v, %v", result, err)
	}
	if !slices.Equal(operations.entered, []uint{7}) || operations.held[7] || operations.held[9] {
		t.Fatalf("cancelled tenant kept a lock or entered a later tenant: entered=%v, held=%v", operations.entered, operations.held)
	}
	if got := ids(store.realms[9], true); !slices.Equal(got, []string{"b-active", "b-edge", "b-idle", "b-idle-old"}) {
		t.Fatalf("cancelled tenant changed a later tenant: %v", got)
	}
}
