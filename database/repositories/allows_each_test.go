package repositories

import (
	"context"
	"strconv"
	"testing"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// allowsEachFixture grants tenant 1's users through every path Allows
// knows: user 1 directly, user 2 through a role, user 3 inactive with both,
// user 4 nothing, user 999 only dangling grants; tenant 2 grants everything
// to users with the same IDs. Users 1000–1599 alternate direct grants.
func allowsEachFixture(t *testing.T, p memberTestProvider, a, b context.Context) []uint {
	t.Helper()
	for _, ctx := range []context.Context{a, b} {
		if err := ensureMemberCatalogue(p.tenant(ctx), permissionSetCatalogue); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[context.Context]map[string]uint{}
	for _, ctx := range []context.Context{a, b} {
		_, _, permissions, _, err := p.open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		all, _ := permissions.All(ctx)
		ids[ctx] = map[string]uint{}
		for _, permission := range all {
			ids[ctx][permission.Name] = permission.ID
		}
	}
	_, roles, _, _, _ := p.open(a)
	editor := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err := roles.Create(a, editor, []uint{ids[a]["access.users.view"], ids[a]["access.roles.view"]}); err != nil {
		t.Fatal(err)
	}
	for id, status := range map[uint]string{1: "active", 2: "active", 3: "inactive", 4: "active"} {
		p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,status)VALUES(1,?,?,?,'hash',?)`, id, "U", "u"+strconv.FormatUint(uint64(id), 10)+"@example.test", status)
		p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,status)VALUES(2,?,?,?,'hash','active')`, id, "T", "t"+strconv.FormatUint(uint64(id), 10)+"@example.test")
		for _, name := range []string{"access.users.view", "access.users.create", "access.roles.view", "access.roles.create"} {
			p.exec(t, `INSERT INTO member_permission_user VALUES(2,?,?)`, ids[b][name], id)
		}
	}
	p.exec(t, `INSERT INTO member_permission_user VALUES(1,?,1)`, ids[a]["access.users.create"])
	p.exec(t, `INSERT INTO member_role_user VALUES(1,?,2)`, editor.ID)
	p.exec(t, `INSERT INTO member_permission_user VALUES(1,?,3)`, ids[a]["access.users.create"])
	p.exec(t, `INSERT INTO member_role_user VALUES(1,?,3)`, editor.ID)
	p.exec(t, `PRAGMA foreign_keys=OFF`)
	p.exec(t, `INSERT INTO member_permission_user VALUES(1,?,999)`, ids[a]["access.roles.create"])
	p.exec(t, `INSERT INTO member_role_user VALUES(1,?,999)`, editor.ID)
	p.exec(t, `PRAGMA foreign_keys=ON`)
	asked := []uint{0, 1, 2, 3, 4, 999, 2, 1}
	for id := uint(1000); id < 1600; id++ {
		p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password)VALUES(1,?,'Bulk',?,'hash')`, id, "bulk"+strconv.FormatUint(uint64(id), 10)+"@example.test")
		if id%2 == 0 {
			p.exec(t, `INSERT INTO member_permission_user VALUES(1,?,?)`, ids[a]["access.roles.create"], id)
		}
		asked = append(asked, id)
	}
	return asked
}

// PERF-F15a: the tenant batch check equals Allows for every user and
// permission (direct, role, inactive, dangling, another tenant's twins) and
// reads 600 IDs in two statements.
func TestTenantAllowsEachEqualsAllows(t *testing.T) {
	p, a, b := memberTestDB(t)
	asked := allowsEachFixture(t, p, a, b)
	_, _, _, checker, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, definition := range permissionSetCatalogue {
		count := traceStatements(t, p, a)
		got, err := checker.AllowsEach(a, asked, definition.Name)
		if err != nil {
			t.Fatal(err)
		}
		if *count != 2 {
			t.Fatalf("%s: %d statements for %d IDs, want 2", definition.Name, *count, len(asked))
		}
		for _, id := range asked {
			want, err := checker.Allows(a, id, definition.Name)
			if err != nil {
				t.Fatal(err)
			}
			if got[id] != want {
				t.Fatalf("user %d %s: AllowsEach %v, Allows %v", id, definition.Name, got[id], want)
			}
		}
	}
	got, _ := checker.AllowsEach(a, []uint{1, 2, 3, 4, 999}, "access.users.create")
	if !got[1] || got[2] || got[3] || got[4] || got[999] {
		t.Fatalf("fixture answers = %v", got)
	}
	if got, err := checker.AllowsEach(a, []uint{0}, "access.users.view"); err != nil || len(got) != 0 {
		t.Fatalf("no users = %v %v", got, err)
	}
}

// PERF-F15a: the landlord batch equals Allows (direct, role, inactive,
// dangling grants).
func TestLandlordAllowsEachEqualsAllows(t *testing.T) {
	p, _, _ := landlordTestDB(t)
	ctx := context.Background()
	ids := landlordPermissionIDs(t, ctx)
	editor := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err := NewRoles().Create(ctx, editor, []uint{ids["access.users.view"], ids["access.roles.view"]}); err != nil {
		t.Fatal(err)
	}
	users := NewUsers()
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "hash"}
	if err := users.CreateWithAccess(ctx, ada, contracts.UserAccess{PermissionIDs: []uint{ids["access.users.create"]}}); err != nil {
		t.Fatal(err)
	}
	cy := &domain.User{Name: "Cy", Email: "cy@example.test", PasswordHash: "hash"}
	if err := users.CreateWithAccess(ctx, cy, contracts.UserAccess{RoleIDs: []uint{editor.ID}}); err != nil {
		t.Fatal(err)
	}
	bob := &domain.User{Name: "Bob", Email: "bob@example.test", PasswordHash: "hash"}
	if err := users.CreateWithAccess(ctx, bob, contracts.UserAccess{RoleIDs: []uint{editor.ID}, PermissionIDs: []uint{ids["access.users.create"]}}); err != nil {
		t.Fatal(err)
	}
	if err := users.SetStatus(ctx, []uint{bob.ID}, domain.StatusInactive, ada.ID); err != nil {
		t.Fatal(err)
	}
	const ghost = 999
	p.exec(t, `INSERT INTO permission_user VALUES(?,?)`, ids["access.roles.create"], ghost)
	p.exec(t, `INSERT INTO role_user VALUES(?,?)`, editor.ID, ghost)
	checker := NewAuthorization()
	asked := []uint{ada.ID, cy.ID, bob.ID, ghost, 0, ada.ID}
	for _, definition := range permissionSetCatalogue {
		count := traceStatements(t, p, ctx)
		got, err := checker.AllowsEach(ctx, asked, definition.Name)
		if err != nil {
			t.Fatal(err)
		}
		if *count != 1 {
			t.Fatalf("%s: %d statements, want 1", definition.Name, *count)
		}
		for _, id := range asked[:4] {
			want, err := checker.Allows(ctx, id, definition.Name)
			if err != nil || got[id] != want {
				t.Fatalf("user %d %s: AllowsEach %v, Allows %v %v", id, definition.Name, got[id], want, err)
			}
		}
	}
}

// PERF-F15a: Authorization.AllowsEach answers users whose set the request
// already holds from it, reads only the others, and stores nothing.
func TestAuthorizationAllowsEachUsesCachedSets(t *testing.T) {
	p, a, b := landlordTestDB(t)
	asked := allowsEachFixture(t, p, a, b)[:6]
	checker := NewAuthorization()
	request := permissionset.With(a)
	// Load user 1's set as a page check would.
	if allowed, err := checker.Allows(request, 1, "access.users.create"); err != nil || !allowed {
		t.Fatal(allowed, err)
	}
	// Change user 1's grants behind the cache: the cached answer must win,
	// as Allows would answer in this request.
	p.exec(t, `DELETE FROM member_permission_user WHERE tenant_id = 1 AND user_id = 1`)
	count := traceStatements(t, p, a)
	got, err := checker.AllowsEach(request, asked, "access.users.create")
	if err != nil {
		t.Fatal(err)
	}
	if !got[1] || got[2] || got[3] || got[4] || got[999] {
		t.Fatalf("answers = %v", got)
	}
	if *count != 1 {
		t.Fatalf("statements = %d, want 1 for the uncached users", *count)
	}
	cache := permissionset.From(request)
	for _, id := range []uint{2, 3, 4, 999} {
		if _, found := cache.Peek(request, id, "access.users.create"); found {
			t.Fatalf("user %d's partial answer was stored", id)
		}
	}
	// Without a cache every user is read; another tenant's twin is not mixed.
	other, err := checker.AllowsEach(b, []uint{1, 4}, "access.users.create")
	if err != nil || !other[1] || !other[4] {
		t.Fatalf("tenant 2 = %v %v", other, err)
	}
	var _ corecontracts.PermissionBatch = checker
}
