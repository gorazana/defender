package security

import (
	"context"
	"testing"
	"time"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/internal/storetest"
)

// supportStore is a support.sessions provider holding sessions by id; Active
// answers by operator and tenant in scope. Ending a session removes it.
type supportStore struct {
	sessions map[string]corecontracts.SupportActor
}

func (s *supportStore) Current(_ context.Context, id string) (corecontracts.SupportActor, bool) {
	actor, ok := s.sessions[id]
	return actor, ok && id != ""
}

func (s *supportStore) Active(ctx context.Context, operator scope.ActorID) (corecontracts.SupportActor, bool) {
	for _, actor := range s.sessions {
		if actor.OperatorID == uint(operator) && scope.TenantID(actor.TenantID) == scope.From(ctx).Tenant {
			return actor, true
		}
	}
	return corecontracts.SupportActor{}, false
}

func (*supportStore) Banner(context.Context, uint) (*corecontracts.SupportBanner, error) {
	return nil, nil
}

const (
	supportTenantA = scope.TenantID(41)
	supportTenantB = scope.TenantID(42)
	operatorID     = 7
	viewRecords    = "contracttest.records.view"
	editRecords    = "contracttest.records.edit"
)

// supportFixture opens a store where tenant A has member 7 (granted
// editRecords) and operator 7 holds a read-only support session "sess-a" in
// tenant A granting viewRecords.
func supportFixture(t *testing.T, bind bool) (*storetest.Store, *supportStore, request) {
	t.Helper()
	support := &supportStore{sessions: map[string]corecontracts.SupportActor{
		"sess-a": {SessionID: "sess-a", TenantID: uint(supportTenantA), OperatorID: operatorID, OperatorLabel: "Operator", ReadOnly: true, Permissions: []string{viewRecords}, ExpiresAt: time.Now().Add(time.Hour)},
	}}
	bound := map[string]any{}
	if bind {
		bound[corecontracts.SupportSessionsBinding] = support
	}
	s := storetest.Open(t, bound)
	now := time.Now().UTC()
	s.Exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, supportTenantA, operatorID, "Member seven", "seven@example.test", "hash", "active", now, now)
	grantDirect(t, s, supportTenantA, operatorID, editRecords)
	member := signedIn(t, s, supportTenantA, operatorID)
	return s, support, member
}

func authenticate(t *testing.T, tenant scope.TenantID, req request) (scope.Actor, error) {
	t.Helper()
	return Identity{}.Authenticate(scope.WithTenant(context.Background(), tenant), req)
}

func withSupport(req request, id string) request {
	out := request{corecontracts.SupportSessionKey: id}
	for k, v := range req {
		out[k] = v
	}
	return out
}

// ADR-23 R59.7.2: a support session for operator 7 in tenant A, while tenant
// A has member 7, is {Support, 7, 0} and answers from the session's grants
// only; member 7 signed in on another browser is still {User, 7, 0} with its
// own grants.
func TestSupportActorIsTheOperatorWithTheSessionGrantsOnly(t *testing.T) {
	_, support, member := supportFixture(t, true)
	actor, err := authenticate(t, supportTenantA, request{corecontracts.SupportSessionKey: "sess-a"})
	if err != nil || actor != (scope.Actor{Kind: scope.Support, ID: operatorID}) {
		t.Fatalf("support actor = %+v, %v", actor, err)
	}
	ctx := scope.WithActor(scope.WithTenant(context.Background(), supportTenantA), actor)
	if allowed, err := (Permissions{}).Allows(ctx, viewRecords); err != nil || !allowed {
		t.Fatalf("support view = %v, %v", allowed, err)
	}
	if allowed, err := (Permissions{}).Allows(ctx, editRecords); err != nil || allowed {
		t.Fatalf("support used member 7's grant: %v, %v", allowed, err)
	}
	each, err := (Permissions{}).AllowsEach(ctx, []string{viewRecords, editRecords})
	if err != nil || !each[viewRecords] || each[editRecords] {
		t.Fatalf("support each = %v, %v", each, err)
	}

	user, err := authenticate(t, supportTenantA, member)
	if err != nil || user != (scope.Actor{Kind: scope.User, ID: operatorID}) {
		t.Fatalf("member actor = %+v, %v", user, err)
	}
	userCtx := scope.WithActor(scope.WithTenant(context.Background(), supportTenantA), user)
	if allowed, err := (Permissions{}).Allows(userCtx, editRecords); err != nil || !allowed {
		t.Fatalf("member edit = %v, %v", allowed, err)
	}
	if allowed, err := (Permissions{}).Allows(userCtx, viewRecords); err != nil || allowed {
		t.Fatalf("member got the session's grant: %v, %v", allowed, err)
	}

	// After the session ends the support actor holds nothing.
	delete(support.sessions, "sess-a")
	if allowed, err := (Permissions{}).Allows(ctx, viewRecords); err != nil || allowed {
		t.Fatalf("ended session view = %v, %v", allowed, err)
	}
}

// ADR-23 R59.7.3: a request naming a support session never falls through to
// the member guard, and a session of tenant A does not authenticate on B.
func TestSupportSessionValueFailsClosed(t *testing.T) {
	_, _, member := supportFixture(t, true)
	for name, tc := range map[string]struct {
		tenant scope.TenantID
		req    request
	}{
		"unknown value with a member session": {supportTenantA, withSupport(member, "unknown")},
		"tenant A session on tenant B":        {supportTenantB, request{corecontracts.SupportSessionKey: "sess-a"}},
		"support value in the installation":   {0, request{corecontracts.SupportSessionKey: "sess-a"}},
	} {
		t.Run(name, func(t *testing.T) {
			actor, err := authenticate(t, tc.tenant, tc.req)
			if errs.KindOf(err) != errs.Unauthenticated || actor != (scope.Actor{}) {
				t.Fatalf("actor = %+v, err = %v", actor, err)
			}
		})
	}
}

func TestSupportSessionWithoutSupportModuleIsUnauthenticated(t *testing.T) {
	_, _, member := supportFixture(t, false)
	actor, err := authenticate(t, supportTenantA, withSupport(member, "sess-a"))
	if errs.KindOf(err) != errs.Unauthenticated || actor != (scope.Actor{}) {
		t.Fatalf("actor = %+v, err = %v", actor, err)
	}
	ctx := scope.WithActor(scope.WithTenant(context.Background(), supportTenantA), scope.Actor{Kind: scope.Support, ID: operatorID})
	if allowed, err := (Permissions{}).Allows(ctx, viewRecords); err != nil || allowed {
		t.Fatalf("unbound support view = %v, %v", allowed, err)
	}
}

// ADR-23 R59.7.4: the port denies System, whatever is granted.
func TestPermissionsDenySystem(t *testing.T) {
	supportFixture(t, true)
	for _, tenant := range []scope.TenantID{0, supportTenantA} {
		ctx := scope.WithActor(scope.WithTenant(context.Background(), tenant), scope.Actor{Kind: scope.System})
		if allowed, err := (Permissions{}).Allows(ctx, editRecords); err != nil || allowed {
			t.Fatalf("tenant %d: System allowed = %v, %v", tenant, allowed, err)
		}
		if units, allowed, err := (Permissions{}).Where(ctx, editRecords); err != nil || allowed || len(units) != 0 {
			t.Fatalf("tenant %d: System where = %v %v %v", tenant, units, allowed, err)
		}
	}
}
