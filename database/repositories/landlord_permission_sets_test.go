package repositories

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	goravelgorm "github.com/goravel/framework/database/gorm"
	"github.com/goravel/framework/foundation"
	foundationmock "github.com/goravel/framework/mocks/foundation"
	"github.com/goravel/sqlite"
	gormio "gorm.io/gorm"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// testOrm is Goravel's ORM on the test SQLite file: the landlord tables
// through facades.Orm(), and the member tables through facades.TenantDB.
type testOrm struct {
	contractsorm.Orm
	db  *gormio.DB
	ctx context.Context
}

func (o testOrm) WithContext(ctx context.Context) contractsorm.Orm { o.ctx = ctx; return o }
func (o testOrm) Connection(string) contractsorm.Orm               { return o }
func (o testOrm) Config() contractsdatabase.Config {
	return contractsdatabase.Config{Driver: "sqlite"}
}

func (o testOrm) Query() contractsorm.Query {
	ctx := o.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return goravelgorm.NewQuery(ctx, nil, o.Config(), o.db, testGrammar{sqlite.NewGrammar(nil, "")}, nil, nil, nil, nil)
}

func (o testOrm) Transaction(fn func(contractsorm.Query) error) error {
	tx, err := o.Query().BeginTransaction()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// testTenantDatabases places every tenant scope on the test file.
type testTenantDatabases struct{}

func (testTenantDatabases) TenantDatabase(ctx context.Context) (corecontracts.TenantDatabase, error) {
	tenant := scope.From(ctx).Tenant
	return corecontracts.TenantDatabase{Driver: "sqlite", TenantID: uint(tenant), Connection: "shared"}, nil
}

// landlordTestDB adds the landlord access tables to the member test file and
// installs an application whose ORM and tenant databases open that file. The
// grant tables have no foreign keys, so dangling grants can be written.
func landlordTestDB(t *testing.T) (memberTestProvider, context.Context, context.Context) {
	t.Helper()
	p, a, b := memberTestDB(t)
	for _, q := range []string{
		`CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,email TEXT UNIQUE,password TEXT,status TEXT DEFAULT 'active',last_sign_in_at TIMESTAMP,email_verified_at TIMESTAMP,password_changed_at TIMESTAMP,password_change_required BOOLEAN DEFAULT 0,mfa_enabled_at TIMESTAMP,avatar_version TEXT DEFAULT '',created_by INTEGER,created_at TIMESTAMP,updated_by INTEGER,updated_at TIMESTAMP)`,
		`CREATE TABLE roles(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE,display_name TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP)`,
		`CREATE TABLE permissions(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE,module TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP)`,
		`CREATE TABLE role_user(role_id INTEGER,user_id INTEGER,PRIMARY KEY(role_id,user_id))`,
		`CREATE TABLE permission_role(permission_id INTEGER,role_id INTEGER,PRIMARY KEY(permission_id,role_id))`,
		`CREATE TABLE permission_user(permission_id INTEGER,user_id INTEGER,PRIMARY KEY(permission_id,user_id))`,
		`CREATE TABLE account_sessions(id TEXT PRIMARY KEY,user_id INTEGER,ended_at INTEGER,ended_reason TEXT)`,
		`CREATE TABLE account_tokens(id TEXT PRIMARY KEY,user_id INTEGER)`,
		`CREATE TABLE account_avatars(user_id INTEGER PRIMARY KEY,version TEXT,media_type TEXT,content_base64 TEXT)`,
	} {
		p.exec(t, q)
	}
	for _, definition := range permissionSetCatalogue {
		p.exec(t, `INSERT INTO permissions(name,module,description)VALUES(?,?,?)`, definition.Name, permissionOwner(definition.Name), definition.Label)
	}
	app := foundationmock.NewApplication(t)
	app.EXPECT().MakeOrm().Return(testOrm{db: p.orm}).Maybe()
	app.EXPECT().Make(corecontracts.TenantDatabaseProviderBinding).Return(testTenantDatabases{}, nil).Maybe()
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
	return p, a, b
}

func landlordPermissionIDs(t *testing.T, ctx context.Context) map[string]uint {
	t.Helper()
	all, err := NewPermissions().All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]uint{}
	for _, permission := range all {
		ids[permission.Name] = permission.ID
	}
	return ids
}

// PERF-F4 review: the landlord set is one statement holding direct and role
// grants of an active account without duplicates, and agrees with the
// uncached Allows for every name; inactive accounts, dangling grants and user
// 0 hold nothing.
func TestLandlordPermissionSetMatchesAllowsInOneStatement(t *testing.T) {
	p, _, _ := landlordTestDB(t)
	ctx := context.Background()
	ids := landlordPermissionIDs(t, ctx)
	editor := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err := NewRoles().Create(ctx, editor, []uint{ids["access.users.view"], ids["access.roles.view"]}); err != nil {
		t.Fatal(err)
	}
	users := NewUsers()
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "hash"}
	// The direct grant overlaps the role grant: no duplicates.
	if err := users.CreateWithAccess(ctx, ada, contracts.UserAccess{RoleIDs: []uint{editor.ID}, PermissionIDs: []uint{ids["access.users.view"], ids["access.users.create"]}}); err != nil {
		t.Fatal(err)
	}
	all := []uint{ids["access.users.view"], ids["access.users.create"], ids["access.roles.view"], ids["access.roles.create"]}
	bob := &domain.User{Name: "Bob", Email: "bob@example.test", PasswordHash: "hash"}
	if err := users.CreateWithAccess(ctx, bob, contracts.UserAccess{RoleIDs: []uint{editor.ID}, PermissionIDs: all}); err != nil {
		t.Fatal(err)
	}
	if err := users.SetStatus(ctx, []uint{bob.ID}, domain.StatusInactive, ada.ID); err != nil {
		t.Fatal(err)
	}
	// Dangling direct and role grants of an account that does not exist.
	const ghost = 999
	p.exec(t, `INSERT INTO permission_user VALUES(?,?)`, ids["access.roles.create"], ghost)
	p.exec(t, `INSERT INTO role_user VALUES(?,?)`, editor.ID, ghost)

	checker := NewAuthorization()
	count := traceStatements(t, p, ctx)
	names, err := checker.Permissions(ctx, ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	if *count != 1 {
		t.Fatalf("landlord permission set took %d statements, want 1", *count)
	}
	slices.Sort(names)
	if want := []string{"access.roles.view", "access.users.create", "access.users.view"}; !slices.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
	for _, user := range []uint{ada.ID, bob.ID, ghost} {
		names, err := checker.Permissions(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		if user != ada.ID && len(names) != 0 {
			t.Fatalf("user %d (inactive or missing) holds %v", user, names)
		}
		for _, definition := range permissionSetCatalogue {
			allowed, err := checker.Allows(ctx, user, definition.Name)
			if err != nil || allowed != slices.Contains(names, definition.Name) {
				t.Fatalf("user %d %s: uncached Allows %v %v disagrees with the set %v", user, definition.Name, allowed, err, names)
			}
		}
	}
	if names, err := checker.Permissions(ctx, 0); err != nil || names != nil {
		t.Fatalf("user 0 = %v %v", names, err)
	}
}

// PERF-F4 review: Authorization.Allows answers N abilities from one load per
// actor and realm when the context carries a permission set, denies a missing
// grant, and never reuses a set for another user, tenant or the landlord
// realm. Without a set every check reads the database.
func TestAuthorizationAllowsAnswersFromThePermissionSet(t *testing.T) {
	p, a, b := landlordTestDB(t)
	base := context.Background()
	ids := landlordPermissionIDs(t, base)
	// Tenant 1 grants a member only access.users.create; tenant 2 holds an
	// account with the same ID and no grant; the landlord account with that
	// ID holds two other permissions.
	if err := ensureMemberCatalogue(p.tenant(a), permissionSetCatalogue); err != nil {
		t.Fatal(err)
	}
	if err := ensureMemberCatalogue(p.tenant(b), permissionSetCatalogue); err != nil {
		t.Fatal(err)
	}
	memberUsers, _, memberPermissions, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	tenantAll, _ := memberPermissions.All(a)
	var create uint
	for _, permission := range tenantAll {
		if permission.Name == "access.users.create" {
			create = permission.ID
		}
	}
	ada := &domain.User{Name: "Member", Email: "member@example.test", PasswordHash: "hash"}
	if err := memberUsers.CreateWithAccess(a, ada, contracts.UserAccess{PermissionIDs: []uint{create}}); err != nil {
		t.Fatal(err)
	}
	p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password)VALUES(2,?,'Twin','twin@test','hash')`, ada.ID)
	p.exec(t, `INSERT INTO users(id,name,email,password)VALUES(?,'Ada','ada@example.test','hash')`, ada.ID)
	p.exec(t, `INSERT INTO permission_user VALUES(?,?),(?,?)`, ids["access.users.view"], ada.ID, ids["access.roles.view"], ada.ID)
	carol := &domain.User{Name: "Carol", Email: "carol@example.test", PasswordHash: "hash"}
	if err := NewUsers().CreateWithAccess(base, carol, contracts.UserAccess{PermissionIDs: []uint{ids["access.roles.create"]}}); err != nil {
		t.Fatal(err)
	}

	checker := NewAuthorization()
	expect := func(ctx context.Context, user uint, want map[string]bool, statements int) int {
		t.Helper()
		count := traceStatements(t, p, ctx)
		for _, definition := range permissionSetCatalogue {
			allowed, err := checker.Allows(ctx, user, definition.Name)
			if err != nil {
				t.Fatal(err)
			}
			if allowed != want[definition.Name] {
				t.Fatalf("user %d %s = %v, want %v", user, definition.Name, allowed, want[definition.Name])
			}
		}
		if statements >= 0 && *count != statements {
			t.Fatalf("user %d: %d checks took %d statements, want %d", user, len(permissionSetCatalogue), *count, statements)
		}
		return *count
	}
	landlord := permissionset.With(base)
	expect(landlord, ada.ID, map[string]bool{"access.users.view": true, "access.roles.view": true}, 1)
	expect(landlord, ada.ID, map[string]bool{"access.users.view": true, "access.roles.view": true}, 0)
	expect(landlord, carol.ID, map[string]bool{"access.roles.create": true}, 1)
	// The same cache in tenant 1, tenant 2, then the landlord realm again.
	cache := permissionset.From(landlord)
	tenantOne := context.WithValue(a, permissionset.ContextKey(), cache)
	tenantTwo := context.WithValue(b, permissionset.ContextKey(), cache)
	expect(tenantOne, ada.ID, map[string]bool{"access.users.create": true}, 1)
	expect(tenantTwo, ada.ID, map[string]bool{}, 1)
	expect(tenantOne, ada.ID, map[string]bool{"access.users.create": true}, 0)
	expect(landlord, ada.ID, map[string]bool{"access.users.view": true, "access.roles.view": true}, 0)
	// No set in the context: every check reads the database.
	if count := expect(base, ada.ID, map[string]bool{"access.users.view": true, "access.roles.view": true}, -1); count < len(permissionSetCatalogue) {
		t.Fatalf("uncached checks took %d statements, want at least one per check", count)
	}
}

// PERF-F4 review: every landlord grant write drops the request's sets and
// reads do not; a request that revokes a landlord grant and checks again sees
// the change.
func TestLandlordGrantWritesInvalidateTheRequestPermissionSets(t *testing.T) {
	_, _, _ = landlordTestDB(t)
	ctx := permissionset.With(context.Background())
	cache := permissionset.From(ctx)
	ids := landlordPermissionIDs(t, ctx)
	view := ids["access.users.view"]
	roles, users, checker := NewRoles(), NewUsers(), NewAuthorization()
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
	check := func(user uint) bool {
		t.Helper()
		allowed, err := checker.Allows(ctx, user, "access.users.view")
		if err != nil {
			t.Fatal(err)
		}
		return allowed
	}
	role := &domain.Role{Name: "viewer", DisplayName: "Viewer"}
	mustBump("Roles.Create", func() error { return roles.Create(ctx, role, []uint{view}) })
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "hash"}
	mustBump("Users.CreateWithAccess", func() error {
		return users.CreateWithAccess(ctx, ada, contracts.UserAccess{RoleIDs: []uint{role.ID}})
	})
	if !check(ada.ID) {
		t.Fatal("role grant denied")
	}
	mustKeep("Users.Get", func() error { _, err := users.Get(ctx, ada.ID); return err })
	mustKeep("Roles.List", func() error { _, err := roles.List(ctx); return err })
	mustKeep("Authorization.Allows", func() error { _, err := checker.Allows(ctx, ada.ID, "access.roles.view"); return err })
	// Same request: revoke through the role, then check again.
	mustBump("Roles.Update", func() error { return roles.Update(ctx, role, nil) })
	if check(ada.ID) {
		t.Fatal("revoked landlord role grant still allowed in the same request")
	}
	mustBump("Users.UpdateWithAccess", func() error {
		return users.UpdateWithAccess(ctx, ada, contracts.UserAccess{PermissionIDs: []uint{view}})
	})
	if !check(ada.ID) {
		t.Fatal("new direct grant not seen in the same request")
	}
	// Same request: revoke the direct grant, then check again.
	mustBump("Users.UpdateWithAccess(revoke)", func() error {
		return users.UpdateWithAccess(ctx, ada, contracts.UserAccess{})
	})
	if check(ada.ID) {
		t.Fatal("revoked landlord direct grant still allowed in the same request")
	}
	mustBump("Roles.Update(grant)", func() error { return roles.Update(ctx, role, []uint{view}) })
	mustBump("Users.AddRole", func() error { return users.AddRole(ctx, []uint{ada.ID}, role.ID) })
	if !check(ada.ID) {
		t.Fatal("added role not seen in the same request")
	}
	mustBump("Users.SetStatus", func() error { return users.SetStatus(ctx, []uint{ada.ID}, domain.StatusInactive, ada.ID) })
	if check(ada.ID) {
		t.Fatal("deactivated landlord account still allowed in the same request")
	}
	mustBump("Users.SetStatus(active)", func() error { return users.SetStatus(ctx, []uint{ada.ID}, domain.StatusActive, ada.ID) })
	if !check(ada.ID) {
		t.Fatal("reactivated account not seen in the same request")
	}
	mustBump("Users.UpdatePassword", func() error { return users.UpdatePassword(ctx, ada.ID, "new", ada.ID, false) })
	mustBump("Roles.Delete", func() error { return roles.Delete(ctx, role.ID) })
	if check(ada.ID) {
		t.Fatal("deleted role still grants in the same request")
	}
	mustBump("Users.Delete", func() error { return users.Delete(ctx, ada.ID) })
	bob := &domain.User{Name: "Bob", Email: "bob@example.test", PasswordHash: "hash"}
	mustBump("Users.Create", func() error { return users.Create(ctx, bob) })
}

// grantWriters are the repository functions that write account existence,
// status or password, role membership, grants or the permission catalogue.
// The tests above exercise the landlord and member user and role writers;
// this list keeps every writer, including those that need a full tenant
// store, deferring grantsChanged.
var grantWriters = []string{
	"Roles.Create", "Roles.Update", "Roles.Delete",
	"MemberRoles.Create", "MemberRoles.Update", "MemberRoles.Delete",
	"Users.Create", "Users.CreateWithAccess", "Users.UpdateWithAccess", "Users.UpdatePassword", "Users.Delete", "Users.SetStatus", "Users.AddRole",
	"MemberUsers.Create", "MemberUsers.CreateWithAccess", "MemberUsers.UpdateWithAccess", "MemberUsers.UpdatePassword", "MemberUsers.Delete", "MemberUsers.SetStatus", "MemberUsers.AddRole",
	"ProvisionTenantOwner", "ResetTenantOwnerPassword",
	"InstallMemberPermissions", "InstallRegisteredPermissions", "ImportMemberAccounts", "PruneMemberPermissions",
	"ExternalIdentities.Resolve", "ExternalIdentities.Erase",
	"PersonalData.Erase",
}

// grantNeutral are the exported user and role repository methods that write
// nothing a permission set depends on. A new exported method on those types
// must be listed here or defer grantsChanged.
var grantNeutral = []string{
	"Count", "FindByIDs", "Get", "List", "Members", "NameTaken", "Credential", "EmailExists", "EmailTaken",
	"FindByEmail", "FindByID", "GetMany", "LandlordAccountsByID", "PasswordChangeRequired", "Recent", "Search",
	// Sign-in time and a same-password rehash change no grant, status or existence.
	"RecordSignIn", "RehashPassword",
}

// PERF-F4 review: every grant writer defers grantsChanged(ctx) as its first
// statement, and no exported user or role repository method escapes the
// classification.
func TestGrantWritersDropThePermissionSets(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	writerTypes := map[string]bool{"Roles": true, "MemberRoles": true, "Users": true, "MemberUsers": true}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key, receiver := fn.Name.Name, ""
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				expr := fn.Recv.List[0].Type
				if star, ok := expr.(*ast.StarExpr); ok {
					expr = star.X
				}
				if ident, ok := expr.(*ast.Ident); ok {
					receiver = ident.Name
					key = receiver + "." + key
				}
			}
			defers := deferGrantsChanged(fn.Body)
			switch {
			case slices.Contains(grantWriters, key):
				found[key] = true
				if !defers {
					t.Errorf("%s (%s) writes grants but does not start with defer grantsChanged(ctx)", key, name)
				}
			case writerTypes[receiver] && fn.Name.IsExported() && !slices.Contains(grantNeutral, fn.Name.Name):
				t.Errorf("%s (%s) is neither a listed grant writer nor grant-neutral", key, name)
			}
		}
	}
	for _, key := range grantWriters {
		if !found[key] {
			t.Errorf("grant writer %s not found", key)
		}
	}
}

func deferGrantsChanged(body *ast.BlockStmt) bool {
	if len(body.List) == 0 {
		return false
	}
	statement, ok := body.List[0].(*ast.DeferStmt)
	if !ok {
		return false
	}
	ident, ok := statement.Call.Fun.(*ast.Ident)
	return ok && ident.Name == "grantsChanged"
}
