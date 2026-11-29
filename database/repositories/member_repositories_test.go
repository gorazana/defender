package repositories

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	goravelgorm "github.com/goravel/framework/database/gorm"
	"github.com/goravel/sqlite"
	sqlite3 "github.com/ncruces/go-sqlite3"
	sqlitedriver "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/embed"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"

	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// memberTestProvider opens core TenantDB on one SQLite file through
// Goravel's ORM, without booting the application.
type memberTestProvider struct {
	orm *gormio.DB
}

// exec runs a fixture statement directly on the test database.
func (p memberTestProvider) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	if err := p.orm.Exec(statement, args...).Error; err != nil {
		t.Fatal(err)
	}
}

// testGrammar is the SQLite grammar without the application JSON service
// (no JSON column is updated here).
type testGrammar struct{ *sqlite.Grammar }

func (testGrammar) CompileJsonColumnsUpdate(values map[string]any) (map[string]any, error) {
	return values, nil
}

func (p memberTestProvider) tenant(ctx context.Context) coredatabase.TenantDB {
	scope, _ := corecontracts.TenantScopeFrom(ctx)
	// The query carries ctx: the entities' "tenant" global scope reads it.
	query := goravelgorm.NewQuery(ctx, nil, contractsdatabase.Config{Driver: "sqlite"}, p.orm, testGrammar{sqlite.NewGrammar(nil, "")}, nil, nil, nil, nil)
	return coredatabase.NewTenantDB(scope.TenantID, "", query, func(fn func(contractsorm.Query) error) error {
		tx, err := query.BeginTransaction()
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	})
}

func (p memberTestProvider) open(ctx context.Context) (*MemberUsers, *MemberRoles, *MemberPermissions, *MemberAuthorization, error) {
	if _, ok := corecontracts.TenantScopeFrom(ctx); !ok {
		return nil, nil, nil, nil, errors.New("missing scope")
	}
	users, roles, permissions, checker := memberRepositories(p.tenant(ctx))
	return users, roles, permissions, checker, nil
}
func memberTestDB(t *testing.T) (memberTestProvider, context.Context, context.Context) {
	t.Helper()
	orm, err := gormio.Open(sqlite.Open(filepath.Join(t.TempDir(), "tenant.sqlite")), &gormio.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := orm.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	p := memberTestProvider{orm: orm}
	for _, q := range []string{
		`PRAGMA foreign_keys=ON`,
		`CREATE TABLE member_sso_policy(tenant_id INTEGER PRIMARY KEY,required BOOLEAN NOT NULL DEFAULT false,break_glass_user_id INTEGER NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE member_external_identities(tenant_id INTEGER,provider_id TEXT,subject TEXT,provider_label TEXT,user_id INTEGER,created_at TEXT,PRIMARY KEY(tenant_id,provider_id,subject))`,
		`CREATE TABLE member_users(tenant_id INTEGER,id INTEGER,name TEXT,email TEXT,password TEXT,created_at TIMESTAMP,created_by INTEGER,updated_at TIMESTAMP,updated_by INTEGER,status TEXT DEFAULT 'active',last_sign_in_at TIMESTAMP,email_verified_at TIMESTAMP,password_changed_at TIMESTAMP,mfa_secret TEXT,mfa_enabled_at TIMESTAMP,mfa_last_step INTEGER DEFAULT 0,password_change_required BOOLEAN DEFAULT 0,avatar_version TEXT DEFAULT '',PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,email))`,
		`CREATE TABLE member_account_sessions(tenant_id INTEGER,id TEXT,user_id INTEGER,device TEXT,address TEXT,created_at INTEGER,last_seen_at INTEGER,ended_at INTEGER,ended_reason TEXT,PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_account_avatars(tenant_id INTEGER,user_id INTEGER,version TEXT,media_type TEXT,content_base64 TEXT,PRIMARY KEY(tenant_id,user_id))`,
		`CREATE TABLE access_person_accounts(tenant_id INTEGER,person_id TEXT,user_id INTEGER,email TEXT,name TEXT,locale TEXT,role_keys TEXT,created_by INTEGER,created_at DATETIME,PRIMARY KEY(tenant_id,person_id))`,
		`CREATE TABLE member_account_tokens(tenant_id INTEGER,id TEXT,user_id INTEGER,purpose TEXT,email TEXT,token_hash TEXT,expires_at INTEGER,used_at INTEGER,created_at INTEGER,PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_roles(tenant_id INTEGER,id INTEGER,name TEXT,display_name TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,name))`,
		`CREATE TABLE member_permissions(tenant_id INTEGER,id INTEGER,name TEXT,module TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,name))`,
		`CREATE TABLE member_role_user(tenant_id INTEGER,role_id INTEGER,user_id INTEGER,PRIMARY KEY(tenant_id,role_id,user_id),FOREIGN KEY(tenant_id,role_id) REFERENCES member_roles(tenant_id,id),FOREIGN KEY(tenant_id,user_id) REFERENCES member_users(tenant_id,id))`,
		`CREATE TABLE member_permission_role(tenant_id INTEGER,permission_id INTEGER,role_id INTEGER,PRIMARY KEY(tenant_id,permission_id,role_id),FOREIGN KEY(tenant_id,permission_id) REFERENCES member_permissions(tenant_id,id),FOREIGN KEY(tenant_id,role_id) REFERENCES member_roles(tenant_id,id))`,
		`CREATE TABLE member_permission_user(tenant_id INTEGER,permission_id INTEGER,user_id INTEGER,PRIMARY KEY(tenant_id,permission_id,user_id),FOREIGN KEY(tenant_id,permission_id) REFERENCES member_permissions(tenant_id,id),FOREIGN KEY(tenant_id,user_id) REFERENCES member_users(tenant_id,id))`,
	} {
		p.exec(t, q)
	}
	return p, corecontracts.WithTenantScope(context.Background(), corecontracts.TenantScope{TenantID: 1, Connection: "shared"}), corecontracts.WithTenantScope(context.Background(), corecontracts.TenantScope{TenantID: 2, Connection: "shared"})
}
func TestTenantRepositoriesIsolateIdentitiesAndGrants(t *testing.T) {
	p, a, b := memberTestDB(t)
	defs := []corecontracts.PermissionDefinition{{Name: "access.users.view", Module: "access", Description: "View users"}}
	for _, ctx := range []context.Context{a, b} {
		if err := ensureMemberCatalogue(p.tenant(ctx), defs); err != nil {
			t.Fatal(err)
		}
	}
	ua, ra, pa, ga, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	ub, rb, pb, gb, err := p.open(b)
	if err != nil {
		t.Fatal(err)
	}
	ap, _ := pa.All(a)
	bp, _ := pb.All(b)
	role := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err = ra.Create(a, role, []uint{ap[0].ID}); err != nil {
		t.Fatal(err)
	}
	alice := &domain.User{Name: "Alice", Email: "same@example.test", PasswordHash: "hash-a"}
	if err = ua.CreateWithAccess(a, alice, contracts.UserAccess{RoleIDs: []uint{role.ID}}); err != nil {
		t.Fatal(err)
	}
	bob := &domain.User{Name: "Bob", Email: "same@example.test", PasswordHash: "hash-b"}
	if err = ub.Create(b, bob); err != nil {
		t.Fatal(err)
	}
	if _, err = ub.Get(b, alice.ID); !errors.Is(err, contracts.ErrUserNotFound) {
		t.Fatalf("cross-tenant user read: %v", err)
	}
	if _, err = rb.Get(b, role.ID); !errors.Is(err, contracts.ErrRoleNotFound) {
		t.Fatalf("cross-tenant role read: %v", err)
	}
	if allowed, err := ga.Allows(a, alice.ID, "access.users.view"); err != nil || !allowed {
		t.Fatalf("role grant: %v %v", allowed, err)
	}
	if allowed, err := gb.Allows(b, alice.ID, "access.users.view"); err != nil || allowed {
		t.Fatalf("cross-tenant grant: %v %v", allowed, err)
	}
	if err = ub.UpdateWithAccess(b, bob, contracts.UserAccess{RoleIDs: []uint{role.ID}}); err == nil {
		t.Fatal("cross-tenant role accepted")
	}
	if err = ub.UpdateWithAccess(b, bob, contracts.UserAccess{PermissionIDs: []uint{ap[0].ID}}); err == nil {
		t.Fatal("cross-tenant permission accepted")
	}
	if err = ub.UpdateWithAccess(b, bob, contracts.UserAccess{PermissionIDs: []uint{bp[0].ID}}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := gb.Allows(b, bob.ID, "access.users.view"); err != nil || !allowed {
		t.Fatalf("direct grant: %v %v", allowed, err)
	}
	if err = ua.UpdatePassword(a, alice.ID, "new-hash", alice.ID, false); err != nil {
		t.Fatal(err)
	}
	read, err := ua.FindByEmail(a, alice.Email)
	if err != nil || read.PasswordHash != "new-hash" || len(read.Roles) != 1 {
		t.Fatalf("tenant account data: %#v %v", read, err)
	}
	page, err := ua.Search(a, contracts.UserQuery{RoleID: role.ID, Search: "Alice", Page: 1, PerPage: 10})
	if err != nil || page.Total != 1 {
		t.Fatalf("directory: %#v %v", page, err)
	}
	if err = ra.Delete(a, role.ID); err != nil {
		t.Fatal(err)
	}
	if allowed, err := ga.Allows(a, alice.ID, "access.users.view"); err != nil || allowed {
		t.Fatalf("deleted role still grants: %v %v", allowed, err)
	}
	if err = ub.Delete(b, bob.ID); err != nil {
		t.Fatal(err)
	}
	if allowed, err := gb.Allows(b, bob.ID, "access.users.view"); err != nil || allowed {
		t.Fatalf("deleted user still grants: %v %v", allowed, err)
	}
}
func TestTenantProvisionOwnerAndCatalogueAreExplicit(t *testing.T) {
	p, a, b := memberTestDB(t)
	defs := []corecontracts.PermissionDefinition{{Name: "access.dashboard.view", Module: "access"}, {Name: "access.users.view", Module: "access"}}
	u := &domain.User{Name: "Owner", Email: "owner@example.test", PasswordHash: "hash"}
	id, err := provisionTenantOwner(p.tenant(a), defs, u)
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		t.Fatal("zero owner")
	}
	if _, err = provisionTenantOwner(p.tenant(a), defs, &domain.User{Name: "Replacement", Email: u.Email, PasswordHash: "replaced"}); err == nil {
		t.Fatal("owner provisioning repeated")
	}
	users, _, perms, gate, _ := p.open(a)
	read, err := users.Get(a, id)
	if err != nil || read.PasswordHash != "hash" {
		t.Fatal("owner password changed")
	}
	for _, d := range defs {
		if ok, err := gate.Allows(a, id, d.Name); err != nil || !ok {
			t.Fatalf("owner grant %s: %v %v", d.Name, ok, err)
		}
	}
	n, _ := perms.Count(a)
	if n != 2 {
		t.Fatalf("catalogue count %d", n)
	}
	if err = ensureMemberCatalogue(p.tenant(a), []corecontracts.PermissionDefinition{{Name: "tenancy.tenants.update", Module: "tenancy"}}); err == nil {
		t.Fatal("platform permission accepted")
	}
	other, _, _, _, _ := p.open(b)
	if n, _ := other.Count(b); n != 0 {
		t.Fatal("provisioned another tenant")
	}
	if _, _, _, _, err = NewMemberRepositories(context.Background()); err == nil {
		t.Fatal("unscoped constructor accepted")
	}
}

// PWD-01: an owner reset in one tenant never touches another tenant's owner,
// even with the same email and identifiers; it flags the owner and ends only
// that owner's sessions.
func TestTenantOwnerResetStaysInItsTenant(t *testing.T) {
	p, a, b := memberTestDB(t)
	defs := []corecontracts.PermissionDefinition{{Name: "access.users.view", Module: "access"}}
	if _, err := resetTenantOwnerPassword(p.tenant(a), "hash-x"); !errors.Is(err, corecontracts.ErrTenantOwnerMissing) {
		t.Fatalf("reset without an owner: %v", err)
	}
	idA, err := provisionTenantOwner(p.tenant(a), defs, &domain.User{Name: "Owner A", Email: "owner@example.test", PasswordHash: "hash-a", PasswordChangeRequired: true})
	if err != nil {
		t.Fatal(err)
	}
	idB, err := provisionTenantOwner(p.tenant(b), defs, &domain.User{Name: "Owner B", Email: "owner@example.test", PasswordHash: "hash-b"})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := tenantOwner(p.tenant(a))
	if err != nil || owner.ID != idA || !owner.PasswordChangeRequired {
		t.Fatalf("owner A = %#v %v", owner, err)
	}
	for _, ctx := range []context.Context{a, b} {
		p.exec(t, `INSERT INTO member_account_sessions(tenant_id,id,user_id,created_at,last_seen_at)VALUES(?,?,?,1,1)`, map[context.Context]uint{a: 1, b: 2}[ctx], "s", map[context.Context]uint{a: idA, b: idB}[ctx])
	}
	ub, _, _, _, _ := p.open(b)
	if required, err := ub.PasswordChangeRequired(b, idB); err != nil || required {
		t.Fatalf("owner B flagged before any reset: %v %v", required, err)
	}
	reset, err := resetTenantOwnerPassword(p.tenant(b), "hash-b2")
	if err != nil || reset.ID != idB || !reset.PasswordChangeRequired {
		t.Fatalf("reset B = %#v %v", reset, err)
	}
	ua, _, _, _, _ := p.open(a)
	if read, _ := ua.Get(a, idA); read.PasswordHash != "hash-a" {
		t.Fatal("tenant B's reset changed tenant A's owner")
	}
	if read, _ := ub.Get(b, idB); read.PasswordHash != "hash-b2" || !read.PasswordChangeRequired {
		t.Fatalf("owner B after reset = %#v", read)
	}
	var open int
	if err := p.orm.Raw(`SELECT COUNT(*) FROM member_account_sessions WHERE ended_at IS NULL AND tenant_id = 1`).Scan(&open).Error; err != nil || open != 1 {
		t.Fatalf("tenant A sessions ended: %d %v", open, err)
	}
	if err := p.orm.Raw(`SELECT COUNT(*) FROM member_account_sessions WHERE ended_at IS NULL AND tenant_id = 2`).Scan(&open).Error; err != nil || open != 0 {
		t.Fatalf("owner B kept a session: %d %v", open, err)
	}
	// Choosing their own password clears the flag in that tenant only.
	if err := ub.UpdatePassword(b, idB, "hash-b3", idB, false); err != nil {
		t.Fatal(err)
	}
	if required, _ := ub.PasswordChangeRequired(b, idB); required {
		t.Fatal("flag kept after the owner chose a password")
	}
	if required, _ := ua.PasswordChangeRequired(a, idA); !required {
		t.Fatal("tenant B's change cleared tenant A's flag")
	}
}

func TestTenantDanglingGrantsAndMatchingIDsCannotCrossTenant(t *testing.T) {
	p, a, b := memberTestDB(t)
	for _, tenant := range []uint{1, 2} {
		for _, q := range []string{`INSERT INTO member_users(tenant_id,id,name,email,password)VALUES(?,7,'User','u@test','hash')`, `INSERT INTO member_roles(tenant_id,id,name,display_name,description)VALUES(?,8,'role','Role','')`, `INSERT INTO member_permissions(tenant_id,id,name,module,description)VALUES(?,9,'access.users.view','access','')`} {
			p.exec(t, q, tenant)
		}
	}
	_, _, _, ga, _ := p.open(a)
	_, _, _, gb, _ := p.open(b)
	p.exec(t, `INSERT INTO member_permission_user VALUES(1,9,7)`)
	if ok, err := gb.Allows(b, 7, "access.users.view"); err != nil || ok {
		t.Fatalf("matching IDs crossed scope: %v %v", ok, err)
	}
	p.exec(t, `PRAGMA foreign_keys=OFF`)
	p.exec(t, `DELETE FROM member_users WHERE tenant_id=1 AND id=7`)
	if ok, err := ga.Allows(a, 7, "access.users.view"); err != nil || ok {
		t.Fatalf("dangling grant authorizes: %v %v", ok, err)
	}
	orphan := &domain.User{Base: coredomain.Base{ID: 7}}
	if err := (&MemberUsers{ga.memberDatabase}).UpdateWithAccess(a, orphan, contracts.UserAccess{}); !errors.Is(err, contracts.ErrUserNotFound) {
		t.Fatalf("missing user update: %v", err)
	}
}

func TestTenantStatusBlocksGrantsAndSignInsAreRecorded(t *testing.T) {
	p, a, _ := memberTestDB(t)
	if err := ensureMemberCatalogue(p.tenant(a), []corecontracts.PermissionDefinition{{Name: "access.users.view", Module: "access", Description: "View users"}}); err != nil {
		t.Fatal(err)
	}
	users, roles, permissions, checker, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := permissions.All(a)
	editor := &domain.Role{Name: "editor", DisplayName: "Editor"}
	if err = roles.Create(a, editor, []uint{all[0].ID}); err != nil {
		t.Fatal(err)
	}
	ada := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "hash"}
	if err = users.CreateWithAccess(a, ada, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	if err = users.AddRole(a, []uint{ada.ID, ada.ID}, editor.ID); err != nil {
		t.Fatal(err)
	}
	if allowed, err := checker.Allows(a, ada.ID, "access.users.view"); err != nil || !allowed {
		t.Fatalf("role added in bulk did not grant access: %v %v", allowed, err)
	}
	at := time.Date(2026, 11, 7, 9, 30, 0, 0, time.UTC)
	if err = users.RecordSignIn(a, ada.ID, at); err != nil {
		t.Fatal(err)
	}
	if err = users.SetStatus(a, []uint{ada.ID}, domain.StatusInactive, ada.ID); err != nil {
		t.Fatal(err)
	}
	stored, err := users.Get(a, ada.ID)
	if err != nil || stored.Status != domain.StatusInactive || stored.LastSignInAt == nil || !stored.LastSignInAt.Equal(at) || len(stored.Roles) != 1 {
		t.Fatalf("stored = %#v %v", stored, err)
	}
	if allowed, err := checker.Allows(a, ada.ID, "access.users.view"); err != nil || allowed {
		t.Fatalf("an inactive tenant account kept its grants: %v %v", allowed, err)
	}
	page, err := users.Search(a, contracts.UserQuery{Status: domain.StatusInactive, Sort: contracts.SortLastActive, Page: 1, PerPage: 10})
	if err != nil || page.Total != 1 {
		t.Fatalf("status filter = %#v %v", page, err)
	}
}

func TestTenantGrantQueriesRemainConstant(t *testing.T) {
	p, a, _ := memberTestDB(t)
	users, roles, permissions, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMemberCatalogue(p.tenant(a), []corecontracts.PermissionDefinition{
		{Name: "access.users.view", Module: "access", Description: "View users"},
		{Name: "access.users.create", Module: "access", Description: "Create users"},
		{Name: "access.roles.view", Module: "access", Description: "View roles"},
		{Name: "access.roles.create", Module: "access", Description: "Create roles"},
		{Name: "access.dashboard.view", Module: "access", Description: "Open the overview"},
	}); err != nil {
		t.Fatal(err)
	}
	catalogue, err := permissions.All(a)
	if err != nil || len(catalogue) != 5 {
		t.Fatalf("catalogue %v %v", catalogue, err)
	}
	for i := 0; i < 20; i++ {
		role := &domain.Role{Name: fmt.Sprintf("role%d", i), DisplayName: fmt.Sprintf("Role%d", i)}
		if err := roles.Create(a, role, nil); err != nil {
			t.Fatal(err)
		}
		user := &domain.User{Name: fmt.Sprintf("User%d", i), Email: fmt.Sprintf("user%d@example.test", i), PasswordHash: "synthetic"}
		access := contracts.UserAccess{RoleIDs: []uint{role.ID}}
		if i%4 == 0 { // five users hold the permission directly
			access.PermissionIDs = []uint{catalogue[0].ID}
		}
		if err := users.CreateWithAccess(a, user, access); err != nil {
			t.Fatal(err)
		}
	}
	count := 0
	raw, err := p.orm.DB()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := raw.Conn(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := connection.Raw(func(raw any) error {
		return raw.(sqlitedriver.Conn).Raw().Trace(sqlite3.TRACE_STMT, func(sqlite3.TraceEvent, any, any) error { count++; return nil })
	}); err != nil {
		t.Fatal(err)
	}
	connection.Close()
	list, err := roles.List(a)
	if err != nil || len(list) != 20 {
		t.Fatalf("roles %d %v", len(list), err)
	}
	if count > 3 {
		t.Fatalf("role list made %d queries for20 rows; want at most3", count)
	}
	count = 0
	role, err := roles.Get(a, list[0].ID)
	if err != nil || role.ID != list[0].ID {
		t.Fatal(err)
	}
	if count > 2 {
		t.Fatalf("single role made %d queries", count)
	}
	count = 0
	page, err := users.Search(a, contracts.UserQuery{PerPage: 20})
	if err != nil || len(page.Users) != 20 {
		t.Fatalf("users %d %v", len(page.Users), err)
	}
	for _, user := range page.Users {
		if len(user.Roles) != 1 {
			t.Fatal("grant hydration lost")
		}
	}
	if count > 8 {
		t.Fatalf("user page made %d queries for20 rows; want at most8", count)
	}
	count = 0
	summaries, err := permissions.List(a)
	if err != nil || len(summaries) != 5 {
		t.Fatalf("permission summaries %d %v", len(summaries), err)
	}
	for _, summary := range summaries {
		want := int64(0)
		if summary.ID == catalogue[0].ID {
			want = 5
		}
		if summary.DirectUsers != want {
			t.Fatalf("%s direct users = %d, want %d", summary.Name, summary.DirectUsers, want)
		}
	}
	// catalogue (1) + role list (at most 3) + one grouped direct count.
	if count > 5 {
		t.Fatalf("permission list made %d queries; want at most5", count)
	}
}

func TestTenantCredentialReadsOneScopedRow(t *testing.T) {
	p, a, b := memberTestDB(t)
	usersA, _, _, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	usersB, _, _, _, err := p.open(b)
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{Name: "Member", Email: "member@example.test", PasswordHash: "synthetic-hash"}
	if err := usersA.CreateWithAccess(a, user, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	active, hash, err := usersA.Credential(a, user.ID)
	if err != nil || !active || hash != "synthetic-hash" {
		t.Fatalf("credential %t %q %v", active, hash, err)
	}
	if _, _, err := usersB.Credential(b, user.ID); !errors.Is(err, contracts.ErrUserNotFound) {
		t.Fatalf("credential crossed tenants: %v", err)
	}
	p.exec(t, "UPDATE member_users SET status = NULL WHERE id = ?", user.ID)
	if active, _, err := usersA.Credential(a, user.ID); err != nil || !active {
		t.Fatalf("NULL status not active: %t %v", active, err)
	}
	p.exec(t, "UPDATE member_users SET status = 'inactive' WHERE id = ?", user.ID)
	if active, _, err := usersA.Credential(a, user.ID); err != nil || active {
		t.Fatalf("inactive account reported active: %t %v", active, err)
	}
}

func TestTenantBulkWritesStayInScope(t *testing.T) {
	p, a, b := memberTestDB(t)
	usersA, rolesA, _, _, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	usersB, _, _, _, err := p.open(b)
	if err != nil {
		t.Fatal(err)
	}
	var idsA []uint
	for i := 0; i < 3; i++ {
		user := &domain.User{Name: fmt.Sprintf("A%d", i), Email: fmt.Sprintf("a%d@example.test", i), PasswordHash: "synthetic"}
		if err := usersA.CreateWithAccess(a, user, contracts.UserAccess{}); err != nil {
			t.Fatal(err)
		}
		idsA = append(idsA, user.ID)
	}
	other := &domain.User{Name: "B", Email: "b@example.test", PasswordHash: "synthetic"}
	if err := usersB.CreateWithAccess(b, other, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}
	// Tenant A's write names tenant B's user id; B must be untouched.
	if err := usersA.SetStatus(a, append(idsA, other.ID), domain.StatusInactive, idsA[0]); err != nil {
		t.Fatal(err)
	}
	loaded, err := usersA.GetMany(a, append(idsA, other.ID))
	if err != nil || len(loaded) != 3 {
		t.Fatalf("GetMany crossed tenants or lost rows: %d %v", len(loaded), err)
	}
	for _, user := range loaded {
		if user.Status != domain.StatusInactive {
			t.Fatalf("%s not deactivated", user.Email)
		}
	}
	if b2, err := usersB.Get(b, other.ID); err != nil || b2.Status != domain.StatusActive {
		t.Fatalf("other tenant changed: %+v %v", b2, err)
	}
	role := &domain.Role{Name: "bulk", DisplayName: "Bulk"}
	if err := rolesA.Create(a, role, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second call must insert nothing new
		if err := usersA.AddRole(a, idsA, role.ID); err != nil {
			t.Fatal(err)
		}
	}
	var assigned int
	if err := p.orm.Raw("SELECT COUNT(*) FROM member_role_user WHERE tenant_id = 1 AND role_id = ?", role.ID).Scan(&assigned).Error; err != nil || assigned != 3 {
		t.Fatalf("assignments %d %v", assigned, err)
	}
}

// An owner role with no holder (its holder deleted) no longer blocks
// provisioning: the new account takes the existing role (R3-REVIEW).
func TestTenantProvisionOwnerReusesUnheldOwnerRole(t *testing.T) {
	p, a, _ := memberTestDB(t)
	defs := []corecontracts.PermissionDefinition{{Name: "access.users.view", Module: "access"}}
	first, err := provisionTenantOwner(p.tenant(a), defs, &domain.User{Name: "Owner", Email: "owner@example.test", PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	users, _, _, gate, _ := p.open(a)
	if err = users.Delete(a, first); err != nil {
		t.Fatal(err)
	}
	if _, err = tenantOwner(p.tenant(a)); !errors.Is(err, corecontracts.ErrTenantOwnerMissing) {
		t.Fatalf("owner after delete: %v", err)
	}
	second, err := provisionTenantOwner(p.tenant(a), defs, &domain.User{Name: "Second", Email: "second@example.test", PasswordHash: "hash-2"})
	if err != nil {
		t.Fatalf("unheld owner role blocked provisioning: %v", err)
	}
	if owner, err := tenantOwner(p.tenant(a)); err != nil || owner.ID != second {
		t.Fatalf("owner %v %v", owner, err)
	}
	if ok, err := gate.Allows(a, second, "access.users.view"); err != nil || !ok {
		t.Fatalf("owner grant: %v %v", ok, err)
	}
	if _, err = provisionTenantOwner(p.tenant(a), defs, &domain.User{Name: "Third", Email: "third@example.test", PasswordHash: "hash-3"}); !errors.Is(err, corecontracts.ErrTenantOwnerExists) {
		t.Fatalf("held owner role: %v", err)
	}
}
