package security

import (
	"context"
	"errors"
	"testing"

	foundationcontract "github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/foundation"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
)

// countingActors is a Find-only directory that counts its reads.
type countingActors struct {
	finds int
	err   error
}

func (c *countingActors) Find(_ context.Context, id uint) (*corecontracts.WorkspaceActor, error) {
	c.finds++
	if c.err != nil {
		return nil, c.err
	}
	return &corecontracts.WorkspaceActor{ID: id, Name: "Person", Email: "p@example.test"}, nil
}

func (c *countingActors) FindByEmail(context.Context, string) (*corecontracts.WorkspaceActor, error) {
	return nil, nil
}

// batchingActors also answers Names in one read.
type batchingActors struct {
	countingActors
	batches int
	got     []uint
}

func (b *batchingActors) Names(_ context.Context, ids []uint) (map[uint]corecontracts.WorkspaceActorName, error) {
	b.batches++
	b.got = append(b.got, ids...)
	out := map[uint]corecontracts.WorkspaceActorName{}
	if b.err != nil {
		return out, b.err
	}
	for _, id := range ids {
		out[id] = corecontracts.WorkspaceActorName{ID: id, Name: "Person"}
	}
	return out, nil
}

func scoped(tenant uint, ctx context.Context) context.Context {
	return scope.WithTenant(ctx, scope.TenantID(tenant))
}

func TestSupportActorsFindReadsOncePerRequest(t *testing.T) {
	inner := &countingActors{}
	actors := SupportActors{Inner: inner}
	request := permissionset.With(context.Background())
	tenantA, tenantB := scoped(1, request), scoped(2, request)
	for i := 0; i < 10; i++ {
		if actor, err := actors.Find(tenantA, 7); err != nil || actor == nil || actor.ID != 7 {
			t.Fatalf("find = %+v, %v", actor, err)
		}
	}
	if inner.finds != 1 {
		t.Fatalf("reads = %d, want 1", inner.finds)
	}
	_, _ = actors.Find(tenantB, 7)
	if inner.finds != 2 {
		t.Fatalf("reads after another tenant = %d, want 2", inner.finds)
	}
	permissionset.Forget(request)
	_, _ = actors.Find(tenantA, 7)
	if inner.finds != 3 {
		t.Fatalf("reads after Forget = %d, want 3", inner.finds)
	}
}

func TestSupportActorsFindWithoutCacheReadsEveryTime(t *testing.T) {
	inner := &countingActors{}
	actors := SupportActors{Inner: inner}
	for i := 0; i < 3; i++ {
		_, _ = actors.Find(context.Background(), 7)
	}
	if inner.finds != 3 {
		t.Fatalf("reads = %d, want 3", inner.finds)
	}
}

func TestSupportActorsNamesBatchesHumans(t *testing.T) {
	inner := &batchingActors{}
	actors := SupportActors{Inner: inner}
	ids := []uint{}
	for i := uint(1); i <= 30; i++ {
		ids = append(ids, i, i)
	}
	names, err := actors.Names(context.Background(), ids)
	if err != nil || len(names) != 30 {
		t.Fatalf("names = %d, %v", len(names), err)
	}
	if inner.batches != 1 || inner.finds != 0 || len(inner.got) != 30 {
		t.Fatalf("batches = %d, finds = %d, ids = %d", inner.batches, inner.finds, len(inner.got))
	}
}

func TestSupportActorsNamesFallsBackAndPropagatesErrors(t *testing.T) {
	inner := &countingActors{}
	names, err := SupportActors{Inner: inner}.Names(context.Background(), []uint{1, 2, 2})
	if err != nil || len(names) != 2 || inner.finds != 2 {
		t.Fatalf("names = %v, %v, finds %d", names, err, inner.finds)
	}
	cause := errors.New("synthetic actor store failure")
	unavailable := errs.Wrap(cause, errs.Unavailable, "access.actors.unavailable")
	failing := &batchingActors{countingActors: countingActors{err: unavailable}}
	if _, err := (SupportActors{Inner: failing}).Names(context.Background(), []uint{1}); errs.KindOf(err) != errs.Unavailable || !errors.Is(err, cause) {
		t.Fatalf("err = %v", err)
	}
}

// supportApp resolves only the support sessions port.
type supportApp struct {
	foundationcontract.Application
	sessions corecontracts.SupportSessions
}

func (a supportApp) Make(any) (any, error) { return a.sessions, nil }

type fixedSupport struct{ actor corecontracts.SupportActor }

func (f fixedSupport) Current(_ context.Context, id string) (corecontracts.SupportActor, bool) {
	return f.actor, id != "" && id == f.actor.SessionID
}
func (f fixedSupport) Active(_ context.Context, operator scope.ActorID) (corecontracts.SupportActor, bool) {
	return f.actor, uint(operator) == f.actor.OperatorID
}
func (fixedSupport) Banner(context.Context, uint) (*corecontracts.SupportBanner, error) {
	return nil, nil
}

// ADR-23 R59.7.2: Find names the support actor in scope after its operator
// (the shell asks for the actor itself); Names only names accounts, so an
// account id equal to the operator id is the member's, from Inner.
func TestSupportActorsNameTheActorAndLeaveAccountsToInner(t *testing.T) {
	const operator = 7
	previous := foundation.App
	foundation.App = supportApp{sessions: fixedSupport{actor: corecontracts.SupportActor{SessionID: "s", TenantID: 1, OperatorID: operator, OperatorLabel: "Operator"}}}
	t.Cleanup(func() { foundation.App = previous })
	inner := &batchingActors{}
	actors := SupportActors{Inner: inner}
	ctx := scope.WithActor(scoped(1, permissionset.With(context.Background())), scope.Actor{Kind: scope.Support, ID: operator})
	actor, err := actors.Find(ctx, operator)
	if err != nil || actor == nil || actor.Name != "Operator" {
		t.Fatalf("support actor = %+v, %v", actor, err)
	}
	names, err := actors.Names(ctx, []uint{operator, 3})
	if err != nil || len(names) != 2 || names[operator].Name != "Person" {
		t.Fatalf("names = %v, %v", names, err)
	}
	if inner.batches != 1 || len(inner.got) != 2 {
		t.Fatalf("inner batches = %d, ids = %v", inner.batches, inner.got)
	}
}
