package usecases_test

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

// directory is an in-memory access store implementing the administration
// ports. Users reference roles and permissions by ID so changes are visible.
type directory struct {
	users       map[uint]*domain.User
	roles       map[uint]*domain.Role
	permissions map[uint]domain.Permission
	userRoles   map[uint][]uint
	userPerms   map[uint][]uint
	nextID      uint
	deleted     []uint
	batches     int
}

func newDirectory() *directory {
	d := &directory{users: map[uint]*domain.User{}, roles: map[uint]*domain.Role{}, permissions: map[uint]domain.Permission{}, userRoles: map[uint][]uint{}, userPerms: map[uint][]uint{}, nextID: 100}
	for id, name := range map[uint]string{1: "access.users.view", 2: "access.users.update", 3: "access.users.delete", 4: "access.roles.update", 5: "finance.ledger.view"} {
		d.permissions[id] = domain.Permission{Base: coredomain.Base{ID: id}, Name: name, Module: "access", Description: name}
	}
	d.addRole(10, "user_admin", 1, 2, 3, 4)
	d.addRole(11, "bursar", 5)
	d.addRole(12, "viewer", 1)
	return d
}

func (d *directory) addRole(id uint, name string, permissionIDs ...uint) {
	role := &domain.Role{Base: coredomain.Base{ID: id}, Name: name, DisplayName: name}
	for _, pid := range permissionIDs {
		role.Permissions = append(role.Permissions, d.permissions[pid])
	}
	d.roles[id] = role
}

func (d *directory) addUser(id uint, email string, roles []uint, permissions []uint) {
	d.users[id] = &domain.User{Base: coredomain.Base{ID: id}, Name: email, Email: email, PasswordHash: "old"}
	d.userRoles[id], d.userPerms[id] = roles, permissions
}

func (d *directory) hydrate(id uint) *domain.User {
	user := *d.users[id]
	user.Roles, user.Permissions = nil, nil
	for _, rid := range d.userRoles[id] {
		user.Roles = append(user.Roles, *d.roles[rid])
	}
	for _, pid := range d.userPerms[id] {
		user.Permissions = append(user.Permissions, d.permissions[pid])
	}
	return &user
}

func (d *directory) Search(context.Context, contracts.UserQuery) (contracts.UserPage, error) {
	return contracts.UserPage{}, nil
}
func (d *directory) Get(_ context.Context, id uint) (*domain.User, error) {
	if _, ok := d.users[id]; !ok {
		return nil, contracts.ErrUserNotFound
	}
	return d.hydrate(id), nil
}
func (d *directory) GetMany(_ context.Context, ids []uint) ([]domain.User, error) {
	d.batches++
	var users []domain.User
	for _, id := range ids {
		if _, ok := d.users[id]; ok {
			users = append(users, *d.hydrate(id))
		}
	}
	return users, nil
}
func (d *directory) EmailTaken(_ context.Context, email string, except uint) (bool, error) {
	for id, user := range d.users {
		if user.Email == email && id != except {
			return true, nil
		}
	}
	return false, nil
}
func (d *directory) CreateWithAccess(_ context.Context, user *domain.User, access contracts.UserAccess) error {
	d.nextID++
	user.ID = d.nextID
	stored := *user
	d.users[user.ID] = &stored
	d.userRoles[user.ID], d.userPerms[user.ID] = access.RoleIDs, access.PermissionIDs
	return nil
}
func (d *directory) UpdateWithAccess(_ context.Context, user *domain.User, access contracts.UserAccess) error {
	d.users[user.ID].Name, d.users[user.ID].Email, d.users[user.ID].UpdatedBy, d.users[user.ID].Status = user.Name, user.Email, user.UpdatedBy, user.Status
	d.userRoles[user.ID], d.userPerms[user.ID] = access.RoleIDs, access.PermissionIDs
	return nil
}
func (d *directory) UpdatePassword(_ context.Context, id uint, hash string, _ uint) error {
	d.users[id].PasswordHash = hash
	return nil
}
func (d *directory) Delete(_ context.Context, id uint) error {
	d.deleted = append(d.deleted, id)
	delete(d.users, id)
	return nil
}
func (d *directory) SetStatus(_ context.Context, ids []uint, status string, _ uint) error {
	for _, id := range ids {
		d.users[id].Status = status
	}
	return nil
}
func (d *directory) AddRole(_ context.Context, ids []uint, roleID uint) error {
	for _, id := range ids {
		held := false
		for _, existing := range d.userRoles[id] {
			held = held || existing == roleID
		}
		if !held {
			d.userRoles[id] = append(d.userRoles[id], roleID)
		}
	}
	return nil
}
func (d *directory) Count(context.Context) (int64, error)               { return int64(len(d.users)), nil }
func (d *directory) Recent(context.Context, int) ([]domain.User, error) { return nil, nil }

type roleStore struct{ *directory }

func (r roleStore) List(context.Context) ([]contracts.RoleSummary, error) {
	var ids []int
	for id := range r.roles {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	var result []contracts.RoleSummary
	for _, id := range ids {
		result = append(result, contracts.RoleSummary{Role: *r.roles[uint(id)]})
	}
	return result, nil
}
func (r roleStore) Get(_ context.Context, id uint) (*domain.Role, error) {
	role, ok := r.roles[id]
	if !ok {
		return nil, contracts.ErrRoleNotFound
	}
	copy := *role
	return &copy, nil
}
func (r roleStore) Members(context.Context, uint, int) ([]domain.User, int64, error) {
	return nil, 0, nil
}
func (r roleStore) NameTaken(_ context.Context, name string) (bool, error) {
	for _, role := range r.roles {
		if role.Name == name {
			return true, nil
		}
	}
	return false, nil
}
func (r roleStore) Create(_ context.Context, role *domain.Role, ids []uint) error {
	r.nextID++
	role.ID = r.nextID
	r.addRole(role.ID, role.Name, ids...)
	return nil
}
func (r roleStore) Update(_ context.Context, role *domain.Role, ids []uint) error {
	r.addRole(role.ID, r.roles[role.ID].Name, ids...)
	r.roles[role.ID].Description = role.Description
	return nil
}
func (r roleStore) Delete(_ context.Context, id uint) error {
	delete(r.roles, id)
	return nil
}
func (r roleStore) FindByIDs(_ context.Context, ids []uint) ([]domain.Role, error) {
	var result []domain.Role
	for _, id := range ids {
		if role, ok := r.roles[id]; ok {
			result = append(result, *role)
		}
	}
	return result, nil
}
func (r roleStore) Count(context.Context) (int64, error) { return int64(len(r.roles)), nil }

type permissionStore struct{ *directory }

func (p permissionStore) List(context.Context) ([]contracts.PermissionSummary, error) {
	return nil, nil
}
func (p permissionStore) All(context.Context) ([]domain.Permission, error) {
	var result []domain.Permission
	for id := uint(1); id <= 5; id++ {
		result = append(result, p.permissions[id])
	}
	return result, nil
}
func (p permissionStore) FindByIDs(_ context.Context, ids []uint) ([]domain.Permission, error) {
	var result []domain.Permission
	for _, id := range ids {
		if permission, ok := p.permissions[id]; ok {
			result = append(result, permission)
		}
	}
	return result, nil
}
func (p permissionStore) Count(context.Context) (int64, error) { return int64(len(p.permissions)), nil }

// fixture: actor 1 is a user administrator without finance access; user 2
// holds the bursar role (finance.view); user 3 is a viewer.
func fixture() (*directory, *usecases.ManageUsers, *usecases.ManageRoles) {
	d := newDirectory()
	d.addUser(1, "admin@example.test", []uint{10}, nil)
	d.addUser(2, "bursar@example.test", []uint{11}, nil)
	d.addUser(3, "viewer@example.test", []uint{12}, nil)
	users := usecases.NewManageUsers(d, roleStore{d}, permissionStore{d}, &passwordHasher{})
	roles := usecases.NewManageRoles(d, roleStore{d}, permissionStore{d})
	return d, users, roles
}

func TestCreateUserGrantsOnlyHeldAccess(t *testing.T) {
	d, users, _ := fixture()
	ctx := context.Background()
	if _, err := users.Create(ctx, 1, usecases.UserInput{Name: "New", Email: "new@example.test", RoleIDs: []uint{11}}); !errors.Is(err, usecases.ErrPrivilegeEscalation) {
		t.Fatalf("assigning a role with unheld permissions: %v", err)
	}
	if _, err := users.Create(ctx, 1, usecases.UserInput{Name: "New", Email: "new@example.test", PermissionIDs: []uint{5}}); !errors.Is(err, usecases.ErrPrivilegeEscalation) {
		t.Fatalf("granting an unheld permission directly: %v", err)
	}
	if _, err := users.Create(ctx, 1, usecases.UserInput{Name: "New", Email: "new@example.test", RoleIDs: []uint{999}}); !errors.Is(err, usecases.ErrInvalidAccess) {
		t.Fatalf("unknown role: %v", err)
	}
	if _, err := users.Create(ctx, 1, usecases.UserInput{Name: "Dup", Email: " VIEWER@example.test "}); !errors.Is(err, usecases.ErrEmailAlreadyRegistered) {
		t.Fatalf("duplicate normalized email: %v", err)
	}
	created, err := users.Create(ctx, 1, usecases.UserInput{Name: "  New Editor ", Email: "New@Example.test", RoleIDs: []uint{12, 12}, PermissionIDs: []uint{2}})
	if err != nil {
		t.Fatal(err)
	}
	// ADR-23 R62: every new account is invited, with the hash of a
	// discarded secret; nobody chooses or sees its password.
	if created.Name != "New Editor" || created.Email != "new@example.test" || created.PasswordHash != "hash" || *created.CreatedBy != 1 || created.Status != domain.StatusInvited {
		t.Fatalf("created user = %#v", created)
	}
	if len(d.userRoles[created.ID]) != 1 || len(d.userPerms[created.ID]) != 1 {
		t.Fatalf("duplicate assignments were stored: %v %v", d.userRoles[created.ID], d.userPerms[created.ID])
	}
}

func TestMorePrivilegedAccountsAreProtected(t *testing.T) {
	d, users, _ := fixture()
	ctx := context.Background()
	recovery, tokens := linkRecovery(d)
	if _, _, err := users.ResetLink(ctx, usecases.LinkActor{Account: 1}, 2, recovery); !errors.Is(err, usecases.ErrProtectedAccess) || len(tokens.rows) != 0 {
		t.Fatalf("reset link for a more privileged account: %v", err)
	}
	if _, err := users.Update(ctx, 1, 2, usecases.UserInput{Name: "x", Email: "bursar@example.test"}); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("edited a more privileged user: %v", err)
	}
	if err := users.Delete(ctx, 1, 2); !errors.Is(err, usecases.ErrProtectedAccess) || len(d.deleted) != 0 {
		t.Fatalf("deleted a more privileged user: %v", err)
	}
	if manageable, _ := users.CanManage(ctx, 1, d.hydrate(2)); manageable {
		t.Fatal("CanManage allowed a protected account")
	}
	if err := users.Delete(ctx, 1, 1); !errors.Is(err, usecases.ErrSelfDelete) {
		t.Fatalf("self delete: %v", err)
	}
	if _, _, err := users.ResetLink(ctx, usecases.LinkActor{Account: 1}, 1, recovery); !errors.Is(err, usecases.ErrSelfLink) {
		t.Fatalf("self reset link: %v", err)
	}
	if _, link, err := users.ResetLink(ctx, usecases.LinkActor{Account: 1}, 3, recovery); err != nil || d.users[3].PasswordHash != "old" || link.URL == "" || link.Purpose != contracts.TokenReset {
		t.Fatalf("reset link for a manageable user: %+v, %v", link, err)
	}
	updated, err := users.Update(ctx, 1, 3, usecases.UserInput{Name: "Viewer", Email: "viewer@example.test", RoleIDs: []uint{10}})
	if err != nil || len(updated.Roles) != 1 || updated.Roles[0].ID != 10 || *updated.UpdatedBy != 1 {
		t.Fatalf("update replaced access incorrectly: %v %#v", err, updated)
	}
	if err := users.Delete(ctx, 1, 3); err != nil || len(d.deleted) != 1 {
		t.Fatalf("delete manageable user: %v", err)
	}
}

func TestGrantableMarksUnheldAccess(t *testing.T) {
	_, users, _ := fixture()
	grantable, err := users.Grantable(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, role := range grantable.Roles {
		allowed[role.Name] = role.Allowed
	}
	for _, permission := range grantable.Permissions {
		allowed[permission.Name] = permission.Allowed
	}
	if allowed["bursar"] || allowed["finance.ledger.view"] || !allowed["viewer"] || !allowed["user_admin"] || !allowed["access.users.update"] {
		t.Fatalf("grantable = %v", allowed)
	}
}

func TestRoleAdministrationRules(t *testing.T) {
	d, _, roles := fixture()
	ctx := context.Background()
	if _, err := roles.Create(ctx, 1, usecases.RoleInput{Name: "finance_lead", DisplayName: "Finance lead", PermissionIDs: []uint{5}}); !errors.Is(err, usecases.ErrPrivilegeEscalation) {
		t.Fatalf("created a role with unheld permissions: %v", err)
	}
	if _, err := roles.Create(ctx, 1, usecases.RoleInput{Name: "Bad Name", DisplayName: "Bad"}); !errors.Is(err, usecases.ErrInvalidAccess) {
		t.Fatalf("invalid machine name: %v", err)
	}
	if _, err := roles.Create(ctx, 1, usecases.RoleInput{Name: "viewer", DisplayName: "Viewer"}); !errors.Is(err, usecases.ErrRoleNameTaken) {
		t.Fatalf("duplicate name: %v", err)
	}
	role, err := roles.Create(ctx, 1, usecases.RoleInput{Name: "team_lead", DisplayName: " Team Lead ", PermissionIDs: []uint{1, 1}})
	if err != nil || role.Name != "team_lead" || len(role.Permissions) != 1 {
		t.Fatalf("create role: %v %#v", err, role)
	}
	if _, err := roles.Update(ctx, 1, 11, usecases.RoleInput{DisplayName: "Bursar"}); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("edited a role with unheld permissions: %v", err)
	}
	if err := roles.Delete(ctx, 1, 11); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("deleted a role with unheld permissions: %v", err)
	}
	if err := roles.Delete(ctx, 1, 10); !errors.Is(err, usecases.ErrRoleHeld) {
		t.Fatalf("deleted a held role: %v", err)
	}
	if err := roles.Delete(ctx, 1, 12); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.roles[12]; ok {
		t.Fatal("role was not deleted")
	}
}

func TestChangePasswordRequiresCurrentPassword(t *testing.T) {
	d, _, _ := fixture()
	hasher := &passwordHasher{}
	sessions := &sessionPort{}
	change := usecases.NewChangePassword(d, hasher, sessions)
	if err := change.Execute(context.Background(), 3, "wrong", "replacement"); !errors.Is(err, usecases.ErrInvalidCredentials) || d.users[3].PasswordHash != "old" || sessions.loginCalls != 0 {
		t.Fatalf("changed password or session without the current one: %v (logins %d)", err, sessions.loginCalls)
	}
	hasher.valid = true
	if err := change.Execute(context.Background(), 3, "old-password", "replacement"); err != nil || d.users[3].PasswordHash != "hash" || hasher.checkedHash != "old" {
		t.Fatalf("change password: %v", err)
	}
	// The current session is renewed under the new credential (new ID and CSRF
	// token); every other session fails its credential check.
	if sessions.loginCalls != 1 || sessions.loginID != 3 {
		t.Fatalf("current session not renewed after password change: %d calls, user %d", sessions.loginCalls, sessions.loginID)
	}
}

func TestStatusChangesRespectAuthority(t *testing.T) {
	d, users, _ := fixture()
	ctx := context.Background()
	if _, err := users.SetStatus(ctx, 1, []uint{1}, domain.StatusInactive); !errors.Is(err, usecases.ErrSelfDeactivate) {
		t.Fatalf("deactivated own account: %v", err)
	}
	if _, err := users.SetStatus(ctx, 1, []uint{3, 2}, domain.StatusInactive); !errors.Is(err, usecases.ErrProtectedAccess) || d.users[3].Status != "" {
		t.Fatalf("bulk change touched a protected account: %v", err)
	}
	if _, err := users.SetStatus(ctx, 1, nil, domain.StatusInactive); !errors.Is(err, usecases.ErrNoSelection) {
		t.Fatalf("empty selection: %v", err)
	}
	if _, err := users.SetStatus(ctx, 1, []uint{3}, "suspended"); !errors.Is(err, usecases.ErrInvalidAccess) {
		t.Fatalf("unknown status: %v", err)
	}
	changed, err := users.SetStatus(ctx, 1, []uint{3, 3}, domain.StatusInactive)
	if err != nil || changed != 1 || d.users[3].Status != domain.StatusInactive {
		t.Fatalf("deactivate viewer: %d %v", changed, err)
	}
	if _, err := users.SetStatus(ctx, 1, []uint{3, 999}, domain.StatusActive); !errors.Is(err, contracts.ErrUserNotFound) || d.users[3].Status != domain.StatusInactive {
		t.Fatalf("unknown target in a bulk change: %v", err)
	}
	// Targets load in one batch per bulk call, not one lookup per id.
	d.batches = 0
	if _, err := users.SetStatus(ctx, 1, []uint{3}, domain.StatusActive); err != nil || d.batches != 1 {
		t.Fatalf("bulk change loaded targets in %d batches: %v", d.batches, err)
	}
}

func TestAssignRoleGrantsOnlyHeldAccess(t *testing.T) {
	d, users, _ := fixture()
	ctx := context.Background()
	if _, err := users.AssignRole(ctx, 1, []uint{3}, 11); !errors.Is(err, usecases.ErrPrivilegeEscalation) {
		t.Fatalf("assigned a role with unheld permissions: %v", err)
	}
	if _, err := users.AssignRole(ctx, 1, []uint{2}, 12); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("changed a protected account: %v", err)
	}
	if _, err := users.AssignRole(ctx, 1, []uint{3}, 10); err != nil || len(d.userRoles[3]) != 2 {
		t.Fatalf("assign role: %v %v", err, d.userRoles[3])
	}
	if _, err := users.AssignRole(ctx, 1, []uint{3}, 10); err != nil || len(d.userRoles[3]) != 2 {
		t.Fatalf("repeated assignment duplicated: %v %v", err, d.userRoles[3])
	}
}

func TestUserQueryNormalization(t *testing.T) {
	query := usecases.NormalizeUserQuery(contracts.UserQuery{Search: "  ada ", Sort: "drop table", Status: "archived", PerPage: 7, Page: -2})
	if query.Search != "ada" || query.Sort != contracts.DefaultUserSort || query.Status != "" || query.PerPage != usecases.DefaultPerPage || query.Page != 1 {
		t.Fatalf("query = %#v", query)
	}
	if kept := usecases.NormalizeUserQuery(contracts.UserQuery{Sort: contracts.SortLastActive, Status: domain.StatusInactive, PerPage: 50}); kept.Sort != contracts.SortLastActive || kept.Status != domain.StatusInactive || kept.PerPage != 50 {
		t.Fatalf("valid query changed: %#v", kept)
	}
}

func TestUpdateCannotDeactivateYourself(t *testing.T) {
	d, users, _ := fixture()
	ctx := context.Background()
	if _, err := users.Update(ctx, 1, 1, usecases.UserInput{Name: "Admin", Email: "admin@example.test", Status: domain.StatusInactive, RoleIDs: []uint{10}}); !errors.Is(err, usecases.ErrSelfDeactivate) {
		t.Fatalf("self deactivation through edit: %v", err)
	}
	if _, err := users.Update(ctx, 1, 3, usecases.UserInput{Name: "Viewer", Email: "viewer@example.test", Status: domain.StatusInactive, RoleIDs: []uint{12}}); err != nil || d.users[3].Status != domain.StatusInactive {
		t.Fatalf("deactivate through edit: %v %q", err, d.users[3].Status)
	}
	created, err := users.Create(ctx, 1, usecases.UserInput{Name: "New", Email: "fresh@example.test", Status: domain.StatusActive})
	if err != nil || created.Status != domain.StatusInvited {
		t.Fatalf("new accounts start invited: %v %#v", err, created)
	}
}

// memTokens is an in-memory contracts.AccountTokens with the store's issue
// rules: a new token withdraws the person's earlier unused ones of its
// purpose, and the issue limit counts the window's tokens.
type memTokens struct{ rows []contracts.AccountToken }

func (m *memTokens) Issue(_ context.Context, token contracts.AccountToken, since time.Time, limit int) (bool, error) {
	n := 0
	for _, row := range m.rows {
		if row.UserID == token.UserID && row.Purpose == token.Purpose && !row.CreatedAt.Before(since) {
			n++
		}
	}
	if limit > 0 && n >= limit {
		return false, nil
	}
	for i := range m.rows {
		if m.rows[i].UserID == token.UserID && m.rows[i].Purpose == token.Purpose {
			m.rows[i].ExpiresAt = time.Time{}
		}
	}
	m.rows = append(m.rows, token)
	return true, nil
}
func (m *memTokens) Find(_ context.Context, purpose, hash string, now time.Time) (contracts.AccountToken, error) {
	for _, row := range m.rows {
		if row.Purpose == purpose && row.Hash == hash && row.ExpiresAt.After(now) {
			return row, nil
		}
	}
	return contracts.AccountToken{}, contracts.ErrTokenInvalid
}
func (m *memTokens) Use(context.Context, string, time.Time) (bool, error) { return false, nil }
func (m *memTokens) MarkEmailVerified(context.Context, uint, string, time.Time) (bool, error) {
	return false, nil
}
func (m *memTokens) Redeem(context.Context, contracts.Redemption) (bool, error) { return false, nil }
func (m *memTokens) Revoke(_ context.Context, user uint, purpose string, now time.Time) (int, error) {
	n := 0
	for i := range m.rows {
		if m.rows[i].UserID == user && m.rows[i].Purpose == purpose && m.rows[i].ExpiresAt.After(now) {
			m.rows[i].ExpiresAt = time.Time{}
			n++
		}
	}
	return n, nil
}
func (m *memTokens) Pending(_ context.Context, purpose string, now time.Time, _ int) ([]contracts.AccountToken, error) {
	var out []contracts.AccountToken
	for _, row := range m.rows {
		if row.Purpose == purpose && row.ExpiresAt.After(now) {
			out = append(out, row)
		}
	}
	return out, nil
}

// fixedLinks resolves every link on one host; mail is not delivered.
type fixedLinks struct{ mailing bool }

func (fixedLinks) Base(_ context.Context, purpose string) (string, error) {
	return "https://example.test/" + purpose + "/", nil
}
func (fixedLinks) Mail(context.Context, string, string) (string, string) { return "s", "t" }
func (l fixedLinks) Ready(context.Context) bool                          { return l.mailing }

// linkRecovery is the link use case on d with in-memory tokens.
func linkRecovery(d *directory) (*usecases.Recovery, *memTokens) {
	tokens := &memTokens{}
	return &usecases.Recovery{Tokens: tokens, Links: fixedLinks{}}, tokens
}

// ADR-23 R62.4: a support session's authority is its session's grants, never
// an account's; it never acts on an owner-standing account.
func TestSupportLinksUseTheSessionGrants(t *testing.T) {
	d, users, _ := fixture()
	ctx := context.Background()
	recovery, _ := linkRecovery(d)
	holds := func(granted ...string) usecases.LinkActor {
		return usecases.LinkActor{Holds: func(_ context.Context, permission string) (bool, error) {
			for _, name := range granted {
				if name == permission {
					return true, nil
				}
			}
			return false, nil
		}}
	}
	if _, _, err := users.ResetLink(ctx, holds(), 3, recovery); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("support without the target's permissions: %v", err)
	}
	if _, link, err := users.ResetLink(ctx, holds("access.users.view"), 3, recovery); err != nil || link.URL == "" {
		t.Fatalf("support covering the target: %+v, %v", link, err)
	}
	d.addRole(20, usecases.OwnerRoleName, 1)
	d.userRoles[3] = []uint{20}
	if _, _, err := users.ResetLink(ctx, holds("access.users.view"), 3, recovery); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("support on an owner-standing account: %v", err)
	}
	// An owner-standing target only by an owner.
	d.userRoles[1] = []uint{10}
	if _, _, err := users.ResetLink(ctx, usecases.LinkActor{Account: 1}, 3, recovery); !errors.Is(err, usecases.ErrProtectedAccess) {
		t.Fatalf("non-owner on an owner-standing account: %v", err)
	}
}

// ADR-23 R62.1: a reset link is for an active account only; an invitation
// link for an invited one.
func TestLinksFollowTheAccountState(t *testing.T) {
	d, users, _ := fixture()
	ctx := context.Background()
	recovery, _ := linkRecovery(d)
	invited, err := users.Create(ctx, 1, usecases.UserInput{Name: "Invitee", Email: "invitee@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := users.ResetLink(ctx, usecases.LinkActor{Account: 1}, invited.ID, recovery); !errors.Is(err, usecases.ErrNotActive) {
		t.Fatalf("reset link for an invited account: %v", err)
	}
	if _, link, err := users.InvitationLink(ctx, usecases.LinkActor{Account: 1}, invited.ID, recovery); err != nil || link.Purpose != contracts.TokenInvite || link.Mailed {
		t.Fatalf("invitation link: %+v, %v", link, err)
	}
	if _, _, err := users.InvitationLink(ctx, usecases.LinkActor{Account: 1}, 3, recovery); !errors.Is(err, usecases.ErrNotInvited) {
		t.Fatalf("invitation link for an active account: %v", err)
	}
}
