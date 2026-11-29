package repositories

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	sqlite3 "github.com/ncruces/go-sqlite3"
	sqlitedriver "github.com/ncruces/go-sqlite3/driver"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// traceSQL records every statement text run on the test connection.
func traceSQL(t *testing.T, p memberTestProvider, ctx context.Context) *[]string {
	t.Helper()
	statements := &[]string{}
	raw, err := p.orm.DB()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := raw.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Raw(func(raw any) error {
		return raw.(sqlitedriver.Conn).Raw().Trace(sqlite3.TRACE_STMT, func(_ sqlite3.TraceEvent, a any, _ any) error {
			*statements = append(*statements, fmt.Sprint(a))
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	connection.Close()
	return statements
}

// PERF-F5: a tenant Get reads only the roles and permissions the user holds,
// never a member count, and returns what the full catalogue read returned.
func TestTenantHydrationReadsOnlyHeldGrants(t *testing.T) {
	p, a, _ := memberTestDB(t)
	users, roles, permissions, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMemberCatalogue(p.tenant(a), permissionSetCatalogue); err != nil {
		t.Fatal(err)
	}
	catalogue, err := permissions.All(a)
	if err != nil || len(catalogue) != 4 {
		t.Fatalf("catalogue %v %v", catalogue, err)
	}
	var held []uint
	for i := 0; i < 20; i++ {
		var grant []uint
		if i == 3 {
			grant = []uint{catalogue[0].ID, catalogue[2].ID}
		}
		role := &domain.Role{Name: fmt.Sprintf("role%02d", i), DisplayName: fmt.Sprintf("Role %02d", 20-i)}
		if err := roles.Create(a, role, grant); err != nil {
			t.Fatal(err)
		}
		if i == 3 || i == 7 {
			held = append(held, role.ID)
		}
	}
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "synthetic"}
	if err := users.CreateWithAccess(a, ada, contracts.UserAccess{RoleIDs: held, PermissionIDs: []uint{catalogue[3].ID}}); err != nil {
		t.Fatal(err)
	}
	bare := &domain.User{Name: "Bare", Email: "bare@example.test", PasswordHash: "synthetic"}
	if err := users.CreateWithAccess(a, bare, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	// Oracle from the full catalogue reads.
	all, err := roles.List(a)
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.Role{}
	for _, summary := range all {
		if summary.ID == held[0] || summary.ID == held[1] {
			want = append(want, summary.Role)
		}
	}
	statements := traceSQL(t, p, a)
	got, err := users.Get(a, ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(*statements) > 6 {
		t.Fatalf("Get took %d statements, want at most 6: %v", len(*statements), *statements)
	}
	for _, statement := range *statements {
		if strings.Contains(statement, "COUNT(") || strings.Contains(statement, "GROUP BY") {
			t.Fatalf("Get counted members: %s", statement)
		}
	}
	if !reflect.DeepEqual(got.Roles, want) {
		t.Fatalf("roles = %+v\nwant %+v", got.Roles, want)
	}
	if len(got.Roles) != 2 || got.Roles[0].Permissions == nil || len(got.Roles[1].Permissions)+len(got.Roles[0].Permissions) != 2 {
		t.Fatalf("role permissions = %+v", got.Roles)
	}
	if !reflect.DeepEqual(got.Permissions, []domain.Permission{catalogue[3]}) {
		t.Fatalf("direct = %+v, want %+v", got.Permissions, catalogue[3])
	}
	*statements = nil
	none, err := users.Get(a, bare.ID)
	if err != nil || len(none.Roles) != 0 || len(none.Permissions) != 0 {
		t.Fatalf("bare = %+v %v", none, err)
	}
	if len(*statements) > 3 {
		t.Fatalf("Get without grants took %d statements, want at most 3", len(*statements))
	}
	// FindByIDs keeps its answer and drops the count.
	*statements = nil
	found, err := roles.FindByIDs(a, []uint{held[1], held[0], held[0]})
	if err != nil || !reflect.DeepEqual(found, want) {
		t.Fatalf("FindByIDs = %+v %v", found, err)
	}
	for _, statement := range *statements {
		if strings.Contains(statement, "COUNT(") {
			t.Fatalf("FindByIDs counted members: %s", statement)
		}
	}
	if found, err := roles.FindByIDs(a, nil); err != nil || found == nil || len(found) != 0 {
		t.Fatalf("FindByIDs(nil) = %v %v", found, err)
	}
}

// PERF-F5: dangling grants are ignored as before.
func TestTenantHydrationIgnoresDanglingGrants(t *testing.T) {
	p, a, _ := memberTestDB(t)
	users, roles, _, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMemberCatalogue(p.tenant(a), permissionSetCatalogue); err != nil {
		t.Fatal(err)
	}
	role := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err := roles.Create(a, role, nil); err != nil {
		t.Fatal(err)
	}
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "synthetic"}
	if err := users.CreateWithAccess(a, ada, contracts.UserAccess{RoleIDs: []uint{role.ID}}); err != nil {
		t.Fatal(err)
	}
	p.exec(t, `PRAGMA foreign_keys=OFF`)
	p.exec(t, `INSERT INTO member_role_user(tenant_id,role_id,user_id) VALUES(1,9999,?)`, ada.ID)
	p.exec(t, `INSERT INTO member_permission_user(tenant_id,permission_id,user_id) VALUES(1,9999,?)`, ada.ID)
	got, err := users.Get(a, ada.ID)
	if err != nil || len(got.Roles) != 1 || got.Roles[0].ID != role.ID || len(got.Permissions) != 0 {
		t.Fatalf("got = %+v %v", got, err)
	}
}

// PERF-F5: tenant Names reads 500 accounts per statement, only active ones,
// only the tenant's, and never the password column.
func TestWorkspaceActorNamesTenant(t *testing.T) {
	p, a, b := landlordTestDB(t)
	users, _, _, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	other, _, _, _, err := p.open(b)
	if err != nil {
		t.Fatal(err)
	}
	ids := []uint{}
	for i := 0; i < 501; i++ {
		user := &domain.User{Name: fmt.Sprintf("User %d", i), Email: fmt.Sprintf("u%d@example.test", i), PasswordHash: "synthetic"}
		if i == 1 {
			user.Name = ""
		}
		if err := users.CreateWithAccess(a, user, contracts.UserAccess{}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, user.ID)
	}
	if err := users.SetStatus(a, []uint{ids[2]}, domain.StatusInactive, ids[0]); err != nil {
		t.Fatal(err)
	}
	outsider := &domain.User{Name: "Outsider", Email: "out@example.test", PasswordHash: "synthetic"}
	if err := other.CreateWithAccess(b, outsider, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	actors := NewWorkspaceActors(NewUsers())
	statements := traceSQL(t, p, a)
	names, err := actors.Names(a, append(ids[:50:50], 0, 99999, ids[0]))
	if err != nil {
		t.Fatal(err)
	}
	if len(*statements) != 1 {
		t.Fatalf("50 names took %d statements, want 1: %v", len(*statements), *statements)
	}
	if strings.Contains(strings.ToLower((*statements)[0]), "password") {
		t.Fatalf("names read the password: %s", (*statements)[0])
	}
	if len(names) != 49 {
		t.Fatalf("names = %d, want 49 (inactive, unknown and 0 absent)", len(names))
	}
	if _, ok := names[ids[2]]; ok {
		t.Fatal("inactive account named")
	}
	if n := names[ids[1]]; n.Name != "" || n.Email != "u1@example.test" || n.Label() != "u1@example.test" {
		t.Fatalf("unnamed account = %+v", n)
	}
	if n := names[ids[0]]; n != (corecontracts.WorkspaceActorName{ID: ids[0], Name: "User 0", Email: "u0@example.test"}) {
		t.Fatalf("named account = %+v", n)
	}
	*statements = nil
	all, err := actors.Names(a, ids)
	if err != nil || len(all) != 500 {
		t.Fatalf("all = %d %v", len(all), err)
	}
	if len(*statements) != 2 {
		t.Fatalf("501 names took %d statements, want 2", len(*statements))
	}
	// Tenant 2 never sees tenant 1's accounts, and tenant 1 never sees its own.
	if fromB, err := actors.Names(b, []uint{ids[0], outsider.ID}); err != nil || len(fromB) != 1 || fromB[outsider.ID].Name != "Outsider" {
		t.Fatalf("tenant 2 = %v %v", fromB, err)
	}
	if outsider.ID != ids[0] {
		if fromA, _ := actors.Names(a, []uint{outsider.ID}); fromA[outsider.ID].Name == "Outsider" {
			t.Fatal("tenant 1 named tenant 2's account")
		}
	}
	// Every name agrees with Find.
	for _, id := range ids[:5] {
		actor, err := actors.Find(a, id)
		if err != nil {
			t.Fatal(err)
		}
		name, ok := all[id]
		if (actor != nil) != ok || (actor != nil && (actor.Name != name.Name || actor.Email != name.Email)) {
			t.Fatalf("id %d: Find %+v, Names %+v", id, actor, name)
		}
	}
}

// PERF-F5: landlord Names follows the same rules in one statement.
func TestWorkspaceActorNamesLandlord(t *testing.T) {
	p, _, _ := landlordTestDB(t)
	ctx := context.Background()
	users := NewUsers()
	ids := []uint{}
	for i := 0; i < 3; i++ {
		user := &domain.User{Name: fmt.Sprintf("Op %d", i), Email: fmt.Sprintf("op%d@example.test", i), PasswordHash: "hash"}
		if err := users.CreateWithAccess(ctx, user, contracts.UserAccess{}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, user.ID)
	}
	if err := users.SetStatus(ctx, []uint{ids[1]}, domain.StatusInactive, ids[0]); err != nil {
		t.Fatal(err)
	}
	statements := traceSQL(t, p, ctx)
	names, err := NewWorkspaceActors(users).Names(ctx, append(ids, 777))
	if err != nil {
		t.Fatal(err)
	}
	if len(*statements) != 1 || strings.Contains(strings.ToLower((*statements)[0]), "password") {
		t.Fatalf("statements = %v", *statements)
	}
	if len(names) != 2 || names[ids[0]].Name != "Op 0" || names[ids[2]].Email != "op2@example.test" {
		t.Fatalf("names = %v", names)
	}
}

// fakeDirectory is a directory without the lean reader.
type fakeDirectory struct {
	contracts.UserDirectory
	calls int
}

func (f *fakeDirectory) GetMany(_ context.Context, ids []uint) ([]domain.User, error) {
	f.calls++
	out := []domain.User{}
	for _, id := range ids {
		out = append(out, domain.User{Name: fmt.Sprintf("U%d", id)})
		out[len(out)-1].ID = id
	}
	return out, nil
}

func TestWorkspaceActorNamesFallsBackToGetMany(t *testing.T) {
	directory := &fakeDirectory{}
	names, err := NewWorkspaceActors(directory).Names(context.Background(), []uint{1, 2, 2, 0})
	if err != nil || len(names) != 2 || directory.calls != 1 || names[2].Name != "U2" {
		t.Fatalf("names = %v %v calls %d", names, err, directory.calls)
	}
	if names, err := NewWorkspaceActors(directory).Names(context.Background(), []uint{0}); err != nil || len(names) != 0 || directory.calls != 1 {
		t.Fatalf("zero-only = %v %v calls %d", names, err, directory.calls)
	}
}

// PERF-F5: the request's identity snapshot sees the request's own rename and
// deactivation (every account writer defers grantsChanged).
func TestActorSnapshotSeesSameRequestWrites(t *testing.T) {
	_, a, _ := landlordTestDB(t)
	ctx := permissionset.With(a)
	users, _, _, _, err := NewMemberRepositories(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "synthetic"}
	if err := users.CreateWithAccess(ctx, ada, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	// The snapshot SupportActors.Find reads through (security imports this
	// package, so the cache is used directly).
	inner := NewWorkspaceActors(NewUsers())
	actors := struct {
		Find func(context.Context, uint) (*corecontracts.WorkspaceActor, error)
	}{Find: func(ctx context.Context, id uint) (*corecontracts.WorkspaceActor, error) {
		return permissionset.From(ctx).Actor(ctx, id, inner.Find)
	}}
	if actor, err := actors.Find(ctx, ada.ID); err != nil || actor == nil || actor.Name != "Ada" {
		t.Fatalf("first = %+v %v", actor, err)
	}
	ada.Name = "Ada Lovelace"
	if err := users.UpdateWithAccess(ctx, ada, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	if actor, err := actors.Find(ctx, ada.ID); err != nil || actor == nil || actor.Name != "Ada Lovelace" {
		t.Fatalf("after rename = %+v %v", actor, err)
	}
	// Role writes reach the cached actor's Roles (licensing reads them).
	roles := &MemberRoles{users.memberDatabase}
	editor := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err := roles.Create(ctx, editor, nil); err != nil {
		t.Fatal(err)
	}
	if err := users.AddRole(ctx, []uint{ada.ID}, editor.ID); err != nil {
		t.Fatal(err)
	}
	if actor, err := actors.Find(ctx, ada.ID); err != nil || actor == nil || !reflect.DeepEqual(actor.Roles, []string{"Editor"}) {
		t.Fatalf("after AddRole = %+v %v", actor, err)
	}
	editor.DisplayName = "Chief editor"
	if err := roles.Update(ctx, editor, nil); err != nil {
		t.Fatal(err)
	}
	if actor, err := actors.Find(ctx, ada.ID); err != nil || actor == nil || !reflect.DeepEqual(actor.Roles, []string{"Chief editor"}) {
		t.Fatalf("after role rename = %+v %v", actor, err)
	}
	if err := roles.Delete(ctx, editor.ID); err != nil {
		t.Fatal(err)
	}
	if actor, err := actors.Find(ctx, ada.ID); err != nil || actor == nil || len(actor.Roles) != 0 {
		t.Fatalf("after role delete = %+v %v", actor, err)
	}
	if err := users.SetStatus(ctx, []uint{ada.ID}, domain.StatusInactive, ada.ID); err != nil {
		t.Fatal(err)
	}
	if actor, err := actors.Find(ctx, ada.ID); err != nil || actor != nil {
		t.Fatalf("after deactivation = %+v %v", actor, err)
	}
}

// PERF-F5: above 500 distinct held roles or permissions, hydration and
// FindByIDs read the whole catalogue instead, with the same answer.
func TestTenantHydrationAboveFiveHundredGrants(t *testing.T) {
	p, a, _ := memberTestDB(t)
	users, roles, permissions, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	const n = 501
	values := func(row func(i int) string) string {
		parts := make([]string, 0, n+1)
		for i := 1; i <= n+1; i++ {
			parts = append(parts, row(i))
		}
		return strings.Join(parts, ",")
	}
	// n+1 roles and permissions; role i grants permission i.
	p.exec(t, `INSERT INTO member_permissions(tenant_id,id,name,module,description) VALUES `+values(func(i int) string {
		return fmt.Sprintf("(1,%d,'m%d.r%03d.a','m%d','')", i, i%7, i, i%7)
	}))
	p.exec(t, `INSERT INTO member_roles(tenant_id,id,name,display_name,description) VALUES `+values(func(i int) string {
		return fmt.Sprintf("(1,%d,'role%03d','Role %03d','')", i, i, (n+1-i)%50)
	}))
	p.exec(t, `INSERT INTO member_permission_role(tenant_id,permission_id,role_id) VALUES `+values(func(i int) string {
		return fmt.Sprintf("(1,%d,%d)", i, i)
	}))
	many := &domain.User{Name: "Many", Email: "many@example.test", PasswordHash: "synthetic"}
	few := &domain.User{Name: "Few", Email: "few@example.test", PasswordHash: "synthetic"}
	for _, user := range []*domain.User{many, few} {
		if err := users.CreateWithAccess(a, user, contracts.UserAccess{}); err != nil {
			t.Fatal(err)
		}
	}
	held := []uint{}
	for i := 1; i <= n; i++ {
		held = append(held, uint(i))
	}
	assign := func(table, column string, user uint, ids []uint) {
		parts := []string{}
		for _, id := range ids {
			parts = append(parts, fmt.Sprintf("(1,%d,%d)", id, user))
		}
		p.exec(t, `INSERT INTO `+table+`(tenant_id,`+column+`,user_id) VALUES `+strings.Join(parts, ","))
	}
	assign("member_role_user", "role_id", many.ID, held)
	assign("member_permission_user", "permission_id", many.ID, held)
	assign("member_role_user", "role_id", few.ID, []uint{n + 1})
	assign("member_permission_user", "permission_id", few.ID, []uint{n + 1})
	// Oracle from the full catalogue reads.
	allRoles, err := roles.List(a)
	if err != nil {
		t.Fatal(err)
	}
	allPermissions, err := permissions.All(a)
	if err != nil {
		t.Fatal(err)
	}
	wantRoles := func(keep func(uint) bool) []domain.Role {
		out := []domain.Role{}
		for _, summary := range allRoles {
			if keep(summary.ID) {
				out = append(out, summary.Role)
			}
		}
		return out
	}
	wantPermissions := func(keep func(uint) bool) []domain.Permission {
		out := []domain.Permission{}
		for _, permission := range allPermissions {
			if keep(permission.ID) {
				out = append(out, permission)
			}
		}
		return out
	}
	isMany := func(id uint) bool { return id <= n }
	isFew := func(id uint) bool { return id == n+1 }
	got, err := users.GetMany(a, []uint{many.ID, few.ID})
	if err != nil || len(got) != 2 {
		t.Fatalf("GetMany = %d %v", len(got), err)
	}
	for _, user := range got {
		keep := isFew
		if user.ID == many.ID {
			keep = isMany
		}
		if want := wantRoles(keep); !reflect.DeepEqual(user.Roles, want) {
			t.Fatalf("%s roles = %d, want %d (or differ)", user.Name, len(user.Roles), len(want))
		}
		if want := wantPermissions(keep); !reflect.DeepEqual(user.Permissions, want) {
			t.Fatalf("%s permissions = %d, want %d (or differ)", user.Name, len(user.Permissions), len(want))
		}
	}
	found, err := roles.FindByIDs(a, held)
	if err != nil || !reflect.DeepEqual(found, wantRoles(isMany)) {
		t.Fatalf("FindByIDs(501) = %d %v", len(found), err)
	}
}
