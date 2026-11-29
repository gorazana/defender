package repositories

import (
	"context"
	"slices"
	"testing"

	sqlite3 "github.com/ncruces/go-sqlite3"
	sqlitedriver "github.com/ncruces/go-sqlite3/driver"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// traceStatements counts the statements run on the test database from now on.
func traceStatements(t *testing.T, p memberTestProvider, ctx context.Context) *int {
	t.Helper()
	count := 0
	raw, err := p.orm.DB()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := raw.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Raw(func(raw any) error {
		return raw.(sqlitedriver.Conn).Raw().Trace(sqlite3.TRACE_STMT, func(sqlite3.TraceEvent, any, any) error { count++; return nil })
	}); err != nil {
		t.Fatal(err)
	}
	connection.Close()
	return &count
}

var permissionSetCatalogue = []corecontracts.PermissionDefinition{
	{Name: "access.users.view", Module: "access", Description: "View users"},
	{Name: "access.users.create", Module: "access", Description: "Create users"},
	{Name: "access.roles.view", Module: "access", Description: "View roles"},
	{Name: "access.roles.create", Module: "access", Description: "Create roles"},
}

// PERF-F4: one statement returns direct and role grants of an active account,
// and agrees with Allows for every catalogue name; tenant 2's rows with the
// same IDs, dangling grants and inactive accounts never count.
func TestTenantPermissionSetMatchesAllowsInOneStatement(t *testing.T) {
	p, a, b := memberTestDB(t)
	for _, ctx := range []context.Context{a, b} {
		if err := ensureMemberCatalogue(p.tenant(ctx), permissionSetCatalogue); err != nil {
			t.Fatal(err)
		}
	}
	users, roles, permissions, checker, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	_, rb, pb, gb, err := p.open(b)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := permissions.All(a)
	byName := map[string]uint{}
	for _, permission := range all {
		byName[permission.Name] = permission.ID
	}
	editor := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err := roles.Create(a, editor, []uint{byName["access.users.view"], byName["access.roles.view"]}); err != nil {
		t.Fatal(err)
	}
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "hash"}
	// The direct grant overlaps the role grant: no duplicates.
	if err := users.CreateWithAccess(a, ada, contracts.UserAccess{RoleIDs: []uint{editor.ID}, PermissionIDs: []uint{byName["access.users.view"], byName["access.users.create"]}}); err != nil {
		t.Fatal(err)
	}
	// Tenant 2 holds the whole catalogue for a user with the same ID.
	bAll, _ := pb.All(b)
	var bIDs []uint
	for _, permission := range bAll {
		bIDs = append(bIDs, permission.ID)
	}
	bRole := &domain.Role{Name: "all", DisplayName: "All"}
	if err := rb.Create(b, bRole, bIDs); err != nil {
		t.Fatal(err)
	}
	p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password)VALUES(2,?,'Twin','twin@test','hash')`, ada.ID)
	p.exec(t, `INSERT INTO member_role_user VALUES(2,?,?)`, bRole.ID, ada.ID)
	if allowed, _ := gb.Allows(b, ada.ID, "access.roles.create"); !allowed {
		t.Fatal("tenant 2 fixture does not grant")
	}

	count := traceStatements(t, p, a)
	names, err := checker.Permissions(a, ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	if *count != 1 {
		t.Fatalf("permission set took %d statements, want 1", *count)
	}
	slices.Sort(names)
	want := []string{"access.roles.view", "access.users.create", "access.users.view"}
	if !slices.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
	for _, definition := range permissionSetCatalogue {
		allowed, err := checker.Allows(a, ada.ID, definition.Name)
		if err != nil || allowed != slices.Contains(names, definition.Name) {
			t.Fatalf("%s: Allows %v %v disagrees with the set", definition.Name, allowed, err)
		}
	}
	if names, err := checker.Permissions(a, 0); err != nil || names != nil {
		t.Fatalf("user 0 = %v %v", names, err)
	}
	if err := users.SetStatus(a, []uint{ada.ID}, domain.StatusInactive, ada.ID); err != nil {
		t.Fatal(err)
	}
	if names, err := checker.Permissions(a, ada.ID); err != nil || len(names) != 0 {
		t.Fatalf("inactive account kept %v %v", names, err)
	}
	p.exec(t, `PRAGMA foreign_keys=OFF`)
	p.exec(t, `DELETE FROM member_users WHERE tenant_id=2 AND id=?`, ada.ID)
	if names, err := gb.Permissions(b, ada.ID); err != nil || len(names) != 0 {
		t.Fatalf("dangling grants in tenant 2 = %v %v", names, err)
	}
}

// PERF-F4: every grant write in a request drops the request's sets; reads do
// not. A request that revokes a grant and checks again sees the change.
func TestTenantGrantWritesInvalidateTheRequestPermissionSets(t *testing.T) {
	p, base, _ := memberTestDB(t)
	if err := ensureMemberCatalogue(p.tenant(base), permissionSetCatalogue); err != nil {
		t.Fatal(err)
	}
	ctx := permissionset.With(base)
	cache := permissionset.From(ctx)
	users, roles, permissions, checker, err := p.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := permissions.All(ctx)
	view := all[0]
	mustBump := func(name string, write func() error) {
		t.Helper()
		before := cache.Generation()
		if err := write(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cache.Generation() == before {
			t.Fatalf("%s did not drop the permission sets", name)
		}
	}
	mustKeep := func(name string, read func() error) {
		t.Helper()
		before := cache.Generation()
		if err := read(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cache.Generation() != before {
			t.Fatalf("read %s dropped the permission sets", name)
		}
	}
	role := &domain.Role{Name: "viewer", DisplayName: "Viewer"}
	mustBump("MemberRoles.Create", func() error { return roles.Create(ctx, role, []uint{view.ID}) })
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "hash"}
	mustBump("MemberUsers.CreateWithAccess", func() error {
		return users.CreateWithAccess(ctx, ada, contracts.UserAccess{RoleIDs: []uint{role.ID}})
	})
	load := func(ctx context.Context, user uint) ([]string, error) { return checker.Permissions(ctx, user) }
	check := func() bool {
		t.Helper()
		allowed, err := cache.Allows(ctx, ada.ID, view.Name, load)
		if err != nil {
			t.Fatal(err)
		}
		return allowed
	}
	if !check() {
		t.Fatal("role grant denied")
	}
	mustKeep("MemberUsers.Get", func() error { _, err := users.Get(ctx, ada.ID); return err })
	mustKeep("MemberRoles.List", func() error { _, err := roles.List(ctx); return err })
	// Same request: revoke through the role, then check again.
	mustBump("MemberRoles.Update", func() error { return roles.Update(ctx, role, nil) })
	if check() {
		t.Fatal("revoked role grant still allowed in the same request")
	}
	mustBump("MemberUsers.UpdateWithAccess", func() error {
		return users.UpdateWithAccess(ctx, ada, contracts.UserAccess{PermissionIDs: []uint{view.ID}})
	})
	if !check() {
		t.Fatal("new direct grant not seen in the same request")
	}
	mustBump("MemberUsers.SetStatus", func() error {
		return users.SetStatus(ctx, []uint{ada.ID}, domain.StatusInactive, ada.ID)
	})
	if check() {
		t.Fatal("deactivated account still allowed in the same request")
	}
	mustBump("MemberUsers.SetStatus(active)", func() error {
		return users.SetStatus(ctx, []uint{ada.ID}, domain.StatusActive, ada.ID)
	})
	mustBump("MemberUsers.AddRole", func() error { return users.AddRole(ctx, []uint{ada.ID}, role.ID) })
	mustBump("MemberUsers.UpdatePassword", func() error { return users.UpdatePassword(ctx, ada.ID, "new", ada.ID, false) })
	mustBump("MemberRoles.Delete", func() error { return roles.Delete(ctx, role.ID) })
	mustBump("MemberUsers.Delete", func() error { return users.Delete(ctx, ada.ID) })
	if check() {
		t.Fatal("deleted account still allowed in the same request")
	}
	bob := &domain.User{Name: "Bob", Email: "bob@example.test", PasswordHash: "hash"}
	mustBump("MemberUsers.Create", func() error { return users.Create(ctx, bob) })
}
