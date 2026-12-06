package usecases

import (
	"context"
	"regexp"
	"strings"

	coredomain "github.com/gorazana/core/domain"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

var roleName = regexp.MustCompile(`^[a-z][a-z0-9_]{1,99}$`)

// RoleInput carries validated role form values. Name is used only on create:
// a role's machine name is stable because seeders and integrations refer to it.
type RoleInput struct {
	Name          string
	DisplayName   string
	Description   string
	PermissionIDs []uint
}

type ManageRoles struct {
	users       contracts.UserDirectory
	roles       contracts.RoleRepository
	permissions contracts.PermissionRepository
}

func NewManageRoles(users contracts.UserDirectory, roles contracts.RoleRepository, permissions contracts.PermissionRepository) *ManageRoles {
	return &ManageRoles{users: users, roles: roles, permissions: permissions}
}

func (m *ManageRoles) List(ctx context.Context) ([]contracts.RoleSummary, error) {
	return m.roles.List(ctx)
}

func (m *ManageRoles) Get(ctx context.Context, id uint) (*domain.Role, error) {
	return m.roles.Get(ctx, id)
}

func (m *ManageRoles) Members(ctx context.Context, id uint, limit int) ([]domain.User, int64, error) {
	return m.roles.Members(ctx, id, limit)
}

func (m *ManageRoles) Grantable(ctx context.Context, actorID uint) (Grantable, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return Grantable{}, err
	}
	return grantable(ctx, a, m.roles, m.permissions)
}

// CanManage reports whether every permission in the role is held by the actor.
func (m *ManageRoles) CanManage(ctx context.Context, actorID uint, role *domain.Role) (bool, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return false, err
	}
	return a.covers(role.Permissions), nil
}

func (m *ManageRoles) Create(ctx context.Context, actorID uint, input RoleInput) (*domain.Role, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(input.Name)
	if !roleName.MatchString(name) {
		return nil, ErrInvalidAccess
	}
	ids := unique(input.PermissionIDs)
	if err := checkPermissions(ctx, a, m.permissions, ids); err != nil {
		return nil, err
	}
	taken, err := m.roles.NameTaken(ctx, name)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrRoleNameTaken
	}
	role := &domain.Role{Name: name, DisplayName: coredomain.CleanName(input.DisplayName), Description: strings.TrimSpace(input.Description)}
	if err := m.roles.Create(ctx, role, ids); err != nil {
		return nil, err
	}
	return m.roles.Get(ctx, role.ID)
}

func (m *ManageRoles) Update(ctx context.Context, actorID, id uint, input RoleInput) (*domain.Role, error) {
	a, role, err := m.authorizeRole(ctx, actorID, id)
	if err != nil {
		return nil, err
	}
	ids := unique(input.PermissionIDs)
	if err := checkPermissions(ctx, a, m.permissions, ids); err != nil {
		return nil, err
	}
	role.DisplayName = coredomain.CleanName(input.DisplayName)
	role.Description = strings.TrimSpace(input.Description)
	if err := m.roles.Update(ctx, role, ids); err != nil {
		return nil, err
	}
	return m.roles.Get(ctx, id)
}

// Delete removes a role and its assignments. Deleting a role you hold would
// remove your own access mid-session, so it is refused.
func (m *ManageRoles) Delete(ctx context.Context, actorID, id uint) error {
	a, _, err := m.authorizeRole(ctx, actorID, id)
	if err != nil {
		return err
	}
	if a.holdsRole(id) {
		return ErrRoleHeld
	}
	return m.roles.Delete(ctx, id)
}

func (m *ManageRoles) authorizeRole(ctx context.Context, actorID, id uint) (*authority, *domain.Role, error) {
	a, err := loadAuthority(ctx, m.users, actorID)
	if err != nil {
		return nil, nil, err
	}
	role, err := m.roles.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if !a.covers(role.Permissions) {
		return nil, nil, ErrProtectedAccess
	}
	return a, role, nil
}

// PermissionCatalogue lists the code-declared permissions for administration.
type PermissionCatalogue struct {
	permissions contracts.PermissionRepository
}

func NewPermissionCatalogue(permissions contracts.PermissionRepository) *PermissionCatalogue {
	return &PermissionCatalogue{permissions: permissions}
}

func (c *PermissionCatalogue) List(ctx context.Context) ([]contracts.PermissionSummary, error) {
	return c.permissions.List(ctx)
}

// ChangePassword lets a signed-in user replace their own password after
// proving the current one. The new hash invalidates every other session; the
// current one is signed in again, which issues a new session ID and CSRF token.
type ChangePassword struct {
	users     contracts.UserDirectory
	passwords contracts.PasswordHasher
	sessions  contracts.Session
}

func NewChangePassword(users contracts.UserDirectory, passwords contracts.PasswordHasher, sessions contracts.Session) *ChangePassword {
	return &ChangePassword{users: users, passwords: passwords, sessions: sessions}
}

func (c *ChangePassword) Execute(ctx context.Context, userID uint, current, replacement string) error {
	user, err := c.users.Get(ctx, userID)
	if err != nil {
		return err
	}
	if !c.passwords.Check(current, user.PasswordHash) {
		return ErrInvalidCredentials
	}
	hash, err := c.passwords.Make(replacement)
	if err != nil {
		return err
	}
	if err := c.users.UpdatePassword(ctx, userID, hash, userID, false); err != nil {
		return err
	}
	return c.sessions.Login(ctx, userID)
}

// Required reports whether the account holds a temporary password that its
// owner must replace before doing anything else.
func (c *ChangePassword) Required(ctx context.Context, userID uint) (bool, error) {
	return c.users.PasswordChangeRequired(ctx, userID)
}

// ChooseRequired replaces a temporary password with one the signed-in person
// chooses. The session proves they signed in with the temporary password, so
// it is not asked again; the new one must differ from it. Like Execute, the
// new hash ends every other session and the current one is signed in again.
func (c *ChangePassword) ChooseRequired(ctx context.Context, userID uint, replacement string) error {
	user, err := c.users.Get(ctx, userID)
	if err != nil {
		return err
	}
	if !user.PasswordChangeRequired {
		return ErrPasswordChangeNotRequired
	}
	if !domain.ValidPassword(replacement) {
		return ErrInvalidCredentials
	}
	if c.passwords.Check(replacement, user.PasswordHash) {
		return ErrPasswordUnchanged
	}
	hash, err := c.passwords.Make(replacement)
	if err != nil {
		return err
	}
	if err := c.users.UpdatePassword(ctx, userID, hash, userID, false); err != nil {
		return err
	}
	return c.sessions.Login(ctx, userID)
}
