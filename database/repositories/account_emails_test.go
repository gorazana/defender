package repositories

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// sameAsFindByEmail asserts that the batch answers every address exactly as
// FindByEmail does.
func sameAsFindByEmail(t *testing.T, ctx context.Context, actors *WorkspaceActors, asked []string, got map[string]corecontracts.WorkspaceActorName) {
	t.Helper()
	for _, email := range asked {
		actor, err := actors.FindByEmail(ctx, email)
		if err != nil {
			t.Fatal(err)
		}
		name, ok := got[strings.ToLower(strings.TrimSpace(email))]
		if (actor != nil) != ok || (actor != nil && (actor.ID != name.ID || actor.Name != name.Name || actor.Email != name.Email)) {
			t.Fatalf("%q: FindByEmail %+v, FindEachByEmail %+v (%v)", email, actor, name, ok)
		}
	}
}

// PERF-F16b: the tenant batch answers like FindByEmail, reads 500 addresses
// per statement, never the password, and only the tenant's accounts.
func TestFindEachByEmailEqualsFindByEmail(t *testing.T) {
	p, a, b := landlordTestDB(t)
	actors := NewWorkspaceActors(NewUsers())
	tenants := map[uint]context.Context{1: a, 2: b}
	for tenant, ctx := range tenants {
		users, _, _, _, err := p.open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20; i++ {
			user := &domain.User{Name: fmt.Sprintf("T%d User %02d", tenant, i), Email: fmt.Sprintf("u%d@example.test", i), PasswordHash: "synthetic"}
			if err := users.CreateWithAccess(ctx, user, contracts.UserAccess{}); err != nil {
				t.Fatal(err)
			}
			if i == 3 {
				if err := users.SetStatus(ctx, []uint{user.ID}, domain.StatusInactive, 1); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// Two rows differing only in case: the first by name decides, like
	// Search's order. In the "dup" pair both are active; in the "off" pair
	// the first is inactive, so the address is not found.
	p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,status) VALUES
		(1,101,'Zed','Dup@example.test','x','active'),(1,102,'Amy','dup@example.test','x','active'),
		(1,103,'Abe','OFF@example.test','x','inactive'),(1,104,'Bea','off@example.test','x','active'),
		(2,102,'T2 Amy','dup@example.test','x','active')`)
	asked := []string{"u0@example.test", " U1@Example.TEST ", "u3@example.test", "u5@example.test", "unknown@example.test",
		"dup@example.test", "DUP@example.test", "off@example.test", "u19@example.test", "u1@example.test", ""}
	statements := traceSQL(t, p, a)
	got, err := actors.FindEachByEmail(a, asked)
	if err != nil {
		t.Fatal(err)
	}
	if len(*statements) != 1 {
		t.Fatalf("statements = %d, want 1: %v", len(*statements), *statements)
	}
	lower := strings.ToLower((*statements)[0])
	if strings.Contains(lower, "password") || !strings.Contains(lower, "lower(email) in") {
		t.Fatalf("statement = %s", (*statements)[0])
	}
	if len(got) != 5 || got["dup@example.test"].ID != 102 || got["u1@example.test"].Name != "T1 User 01" {
		t.Fatalf("got = %v", got)
	}
	if _, ok := got["u3@example.test"]; ok {
		t.Fatal("inactive account found")
	}
	if _, ok := got["off@example.test"]; ok {
		t.Fatal("an inactive first match must hide the address, as FindByEmail does")
	}
	sameAsFindByEmail(t, a, actors, asked, got)
	// Tenant 2 has the same addresses (and account 102 under the same
	// address and ID) and sees only its own rows.
	fromB, err := actors.FindEachByEmail(b, asked)
	if err != nil {
		t.Fatal(err)
	}
	if len(fromB) != 5 || fromB["u0@example.test"].Name != "T2 User 00" || fromB["dup@example.test"] != (corecontracts.WorkspaceActorName{ID: 102, Name: "T2 Amy", Email: "dup@example.test"}) {
		t.Fatalf("tenant 2 = %v", fromB)
	}
	if _, ok := fromB["off@example.test"]; ok {
		t.Fatal("tenant 2 found tenant 1's account")
	}
	sameAsFindByEmail(t, b, actors, asked, fromB)
	// 20 addresses take one statement, 501 take two.
	many := []string{}
	for i := 0; i < 501; i++ {
		many = append(many, fmt.Sprintf("u%d@example.test", i))
	}
	*statements = nil
	if found, err := actors.FindEachByEmail(a, many[:20]); err != nil || len(found) != 19 || len(*statements) != 1 {
		t.Fatalf("20: %d found, %v, %d statements", len(found), err, len(*statements))
	}
	*statements = nil
	if found, err := actors.FindEachByEmail(a, many); err != nil || len(found) != 19 || len(*statements) != 2 {
		t.Fatalf("501: %d found, %v, %d statements", len(found), err, len(*statements))
	}
	// Nothing to ask reads nothing.
	*statements = nil
	if found, err := actors.FindEachByEmail(a, []string{" ", ""}); err != nil || found == nil || len(found) != 0 || len(*statements) != 0 {
		t.Fatalf("empty: %v %v %d", found, err, len(*statements))
	}
}

// PERF-F16b: the landlord batch follows the same rules.
func TestFindEachByEmailLandlord(t *testing.T) {
	p, _, _ := landlordTestDB(t)
	ctx := context.Background()
	users := NewUsers()
	for i := 0; i < 3; i++ {
		user := &domain.User{Name: fmt.Sprintf("Op %d", i), Email: fmt.Sprintf("op%d@example.test", i), PasswordHash: "hash"}
		if err := users.CreateWithAccess(ctx, user, contracts.UserAccess{}); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if err := users.SetStatus(ctx, []uint{user.ID}, domain.StatusInactive, 1); err != nil {
				t.Fatal(err)
			}
		}
	}
	p.exec(t, `INSERT INTO users(name,email,password,status) VALUES('Zed','Pair@example.test','x','active'),('Amy','pair@example.test','x','active')`)
	actors := NewWorkspaceActors(users)
	asked := []string{"OP0@example.test", "op1@example.test", "op2@example.test", "pair@example.test", "none@example.test"}
	statements := traceSQL(t, p, ctx)
	got, err := actors.FindEachByEmail(ctx, asked)
	if err != nil {
		t.Fatal(err)
	}
	if len(*statements) != 1 || strings.Contains(strings.ToLower((*statements)[0]), "password") {
		t.Fatalf("statements = %v", *statements)
	}
	if len(got) != 3 || got["pair@example.test"].Name != "Amy" {
		t.Fatalf("got = %v", got)
	}
	sameAsFindByEmail(t, ctx, actors, asked, got)
}

// PERF-F16b, accepted change: the batch matches the whole address, so it
// finds an account that the old substring search (five rows) missed.
func TestFindEachByEmailFindsWhatSearchMissed(t *testing.T) {
	p, a, _ := landlordTestDB(t)
	users, _, _, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		user := &domain.User{Name: fmt.Sprintf("A%d", i), Email: fmt.Sprintf("x%dann@example.test", i), PasswordHash: "synthetic"}
		if err := users.CreateWithAccess(a, user, contracts.UserAccess{}); err != nil {
			t.Fatal(err)
		}
	}
	ann := &domain.User{Name: "Zz Ann", Email: "ann@example.test", PasswordHash: "synthetic"}
	if err := users.CreateWithAccess(a, ann, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	actors := NewWorkspaceActors(NewUsers())
	old, err := actors.FindByEmail(a, "ann@example.test")
	if err != nil || old != nil {
		t.Fatalf("the old lookup was expected to miss: %+v %v", old, err)
	}
	got, err := actors.FindEachByEmail(a, []string{"ann@example.test"})
	if err != nil || got["ann@example.test"].ID != ann.ID {
		t.Fatalf("got = %v %v", got, err)
	}
}

// PERF-F16b: the tenant reader refuses to run without a tenant scope; it
// never reads the landlord tables instead.
func TestMemberAccountsByEmailRequiresScope(t *testing.T) {
	p, a, _ := landlordTestDB(t)
	users, _, _, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := users.accountsByEmail(context.Background(), []string{"u@example.test"}); err == nil {
		t.Fatalf("no scope gave rows %v and no error", rows)
	}
}

// emailDirectory is a directory without the lean email reader.
type emailDirectory struct {
	contracts.UserDirectory
	searches int
	fail     error
}

func (d *emailDirectory) Search(_ context.Context, q contracts.UserQuery) (contracts.UserPage, error) {
	d.searches++
	if d.fail != nil && q.Search == "bad@example.test" {
		return contracts.UserPage{}, d.fail
	}
	if q.Search == "known@example.test" {
		user := domain.User{Name: "Known", Email: "known@example.test"}
		user.ID = 7
		return contracts.UserPage{Users: []domain.User{user}, Total: 1}, nil
	}
	return contracts.UserPage{}, nil
}

func (d *emailDirectory) Get(_ context.Context, id uint) (*domain.User, error) {
	user := &domain.User{Name: "Known", Email: "known@example.test"}
	user.ID = id
	return user, nil
}

func TestFindEachByEmailFallsBackWithoutReader(t *testing.T) {
	down := errors.New("down")
	directory := &emailDirectory{fail: down}
	got, err := NewWorkspaceActors(directory).FindEachByEmail(context.Background(), []string{"KNOWN@example.test", "bad@example.test", "known@example.test", "other@example.test"})
	if !errors.Is(err, down) || directory.searches != 3 || len(got) != 1 || got["known@example.test"].ID != 7 {
		t.Fatalf("got %v err %v searches %d", got, err, directory.searches)
	}
}
