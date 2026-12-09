package fixture

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
)

// A trigger pauses the first policy INSERT at an advisory lock. On the old
// implementation this is AFTER eligibility validation; deactivation can commit
// while no policy row exists. With the fix it pauses before either critical
// section, and both operations must queue before either can change eligibility.
func policyCreationRace(t *testing.T, ctx context.Context, owner uint) {
	t.Helper()
	tenant := scope.From(ctx).Tenant
	pool, e := facades.Orm().DB()
	if e != nil {
		t.Fatal(e)
	}
	control, e := pool.Conn(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer control.Close()
	key := int64(tenant%1000000000) + 1200000000
	fn := fmt.Sprintf("sso_policy_pause_%d", tenant)
	if _, e = pool.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.tenant_id = %d THEN PERFORM pg_advisory_xact_lock(%d); END IF; RETURN NEW; END $$`, fn, tenant, key)); e != nil {
		t.Fatal(e)
	}
	if _, e = pool.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON member_sso_policy FOR EACH ROW EXECUTE FUNCTION %s()`, fn, fn)); e != nil {
		t.Fatal(e)
	}
	defer func() {
		_, _ = pool.Exec("DROP TRIGGER " + fn + " ON member_sso_policy")
		_, _ = pool.Exec("DROP FUNCTION " + fn + "()")
	}()
	if _, e = control.ExecContext(ctx, "SELECT pg_advisory_lock($1)", key); e != nil {
		t.Fatal(e)
	}
	unlocked := false
	unlock := func() {
		if !unlocked {
			_, _ = control.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key)
			unlocked = true
		}
	}
	defer unlock()
	enabled := make(chan error, 1)
	deactivated := make(chan error, 1)
	repo := repositories.ExternalIdentities{}
	go func() { enabled <- repo.SavePolicy(ctx, contracts.SSOPolicy{Required: true, BreakGlassUserID: owner}) }()
	waiters := func() int {
		var n int
		if e := pool.QueryRow("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=$1 AND NOT granted", key).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	deadline := time.Now().Add(10 * time.Second)
	for waiters() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("policy enable did not reach INSERT barrier")
		}
		time.Sleep(10 * time.Millisecond)
	}
	users, _, _, _, e := repositories.NewMemberRepositories(ctx)
	if e != nil {
		t.Fatal(e)
	}
	go func() { deactivated <- users.SetStatus(ctx, []uint{owner}, domain.StatusInactive, owner) }()
	for waiters() < 2 {
		select {
		case e := <-deactivated:
			unlock()
			<-enabled
			t.Fatalf("deactivation escaped initial policy barrier: %v", e)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("deactivation did not share initial policy barrier")
		}
		time.Sleep(10 * time.Millisecond)
	}
	unlock()
	if e := <-enabled; e != nil {
		t.Fatal("enable failed", e)
	}
	if e := <-deactivated; e == nil {
		t.Fatal("deactivated required recovery administrator")
	}
	p, e := repo.Policy(ctx)
	if e != nil || !p.Required || p.BreakGlassUserID != owner {
		t.Fatal(p, e)
	}
	u, e := users.FindByID(ctx, owner)
	if e != nil || !u.Active() {
		t.Fatal("required policy lost active recovery administrator", e)
	}
	if e = repo.SavePolicy(ctx, contracts.SSOPolicy{}); e != nil {
		t.Fatal(e)
	}
}
