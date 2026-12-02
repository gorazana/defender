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

func TestSupportActorsAPIIdentityNeverReachesInner(t *testing.T) {
	inner := &batchingActors{}
	actors := SupportActors{Inner: inner}
	ctx := permissionset.With(context.Background())
	api := uint((1 << 62) + (1 << 61))
	if !corecontracts.IsAPIIdentity(api) {
		t.Fatal("test ID is not an API identity")
	}
	if actor, err := actors.Find(ctx, api); err != nil || actor != nil {
		t.Fatalf("find = %+v, %v", actor, err)
	}
	names, err := actors.Names(ctx, []uint{api, 0})
	if err != nil || len(names) != 0 {
		t.Fatalf("names = %v, %v", names, err)
	}
	if inner.finds != 0 || inner.batches != 0 {
		t.Fatalf("inner reached: finds %d, batches %d", inner.finds, inner.batches)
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

func (f fixedSupport) Current(context.Context) (corecontracts.SupportActor, bool) {
	return f.actor, true
}
func (fixedSupport) Banner(context.Context, uint) (*corecontracts.SupportBanner, error) {
	return nil, nil
}

// PERF-F5: Names names the request's own support identity after its operator,
// like Find, never another support identity, and batches only the humans.
func TestSupportActorsNamesSupportIdentityLikeFind(t *testing.T) {
	support := corecontracts.SupportIdentityBase + 5
	other := corecontracts.SupportIdentityBase + 6
	if !corecontracts.IsSupportIdentity(support) || !corecontracts.IsSupportIdentity(other) {
		t.Fatal("test IDs are not support identities")
	}
	previous := foundation.App
	foundation.App = supportApp{sessions: fixedSupport{actor: corecontracts.SupportActor{IdentityID: support, OperatorLabel: "Operator"}}}
	t.Cleanup(func() { foundation.App = previous })
	inner := &batchingActors{}
	actors := SupportActors{Inner: inner}
	ctx := scoped(1, permissionset.With(context.Background()))
	names, err := actors.Names(ctx, []uint{support, other, 3})
	if err != nil || len(names) != 2 {
		t.Fatalf("names = %v, %v", names, err)
	}
	actor, err := actors.Find(ctx, support)
	if err != nil || actor == nil || names[support] != (corecontracts.WorkspaceActorName{ID: support, Name: actor.Name}) || actor.Name != "Operator" {
		t.Fatalf("support name = %+v, find %+v %v", names[support], actor, err)
	}
	if actor, _ := actors.Find(ctx, other); actor != nil {
		t.Fatalf("other support identity found: %+v", actor)
	}
	if _, ok := names[other]; ok {
		t.Fatal("another support identity named")
	}
	if inner.batches != 1 || len(inner.got) != 1 || inner.got[0] != 3 {
		t.Fatalf("inner batches = %d, ids = %v", inner.batches, inner.got)
	}
	// Outside a tenant scope no support session applies.
	if names, err := actors.Names(permissionset.With(context.Background()), []uint{support}); err != nil || len(names) != 0 {
		t.Fatalf("unscoped = %v, %v", names, err)
	}
}
