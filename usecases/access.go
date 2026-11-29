package usecases

import (
	"context"
	"errors"
	"sort"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// Administration follows two rules that prevent privilege escalation:
//  1. An actor manages only users and roles whose access is a subset of the
//     actor's own effective permissions.
//  2. An actor assigns only roles and permissions within that same set.
var (
	ErrPrivilegeEscalation = errors.New("access can only be granted from permissions you hold")
	ErrProtectedAccess     = errors.New("target has access the actor does not hold")
	ErrInvalidAccess       = errors.New("unknown role or permission")
	ErrSelfDelete          = errors.New("you cannot delete your own account")
	ErrSelfDeactivate      = errors.New("you cannot deactivate your own account")
	ErrNoSelection         = errors.New("no accounts were selected")
	ErrRoleHeld            = errors.New("you cannot delete a role you hold")
	ErrRoleNameTaken       = errors.New("role name is already in use")
	// ErrPasswordChangeNotRequired refuses the forced-change form for an
	// account that holds its own password.
	ErrPasswordChangeNotRequired = errors.New("the account does not need a new password")
	// ErrPasswordUnchanged refuses a "new" password equal to the temporary one.
	ErrPasswordUnchanged = errors.New("choose a password different from the temporary one")
)

// Grantable lists the catalogue with the actor's ability to assign each entry.
type Grantable struct {
	Roles       []GrantableRole
	Permissions []GrantablePermission
}

type GrantableRole struct {
	domain.Role
	Allowed bool
}

type GrantablePermission struct {
	domain.Permission
	Allowed bool
}

type authority struct {
	actor *domain.User
	held  map[uint]bool
}

func loadAuthority(ctx context.Context, users contracts.UserDirectory, actorID uint) (*authority, error) {
	actor, err := users.Get(ctx, actorID)
	if err != nil {
		return nil, err
	}
	held := make(map[uint]bool)
	for _, permission := range actor.EffectivePermissions() {
		held[permission.ID] = true
	}
	return &authority{actor: actor, held: held}, nil
}

func (a *authority) covers(permissions []domain.Permission) bool {
	for _, permission := range permissions {
		if !a.held[permission.ID] {
			return false
		}
	}
	return true
}

func (a *authority) holdsRole(roleID uint) bool {
	for _, role := range a.actor.Roles {
		if role.ID == roleID {
			return true
		}
	}
	return false
}

func grantable(ctx context.Context, a *authority, roles contracts.RoleRepository, permissions contracts.PermissionRepository) (Grantable, error) {
	var result Grantable
	summaries, err := roles.List(ctx)
	if err != nil {
		return result, err
	}
	for _, summary := range summaries {
		result.Roles = append(result.Roles, GrantableRole{Role: summary.Role, Allowed: a.covers(summary.Permissions)})
	}
	all, err := permissions.All(ctx)
	if err != nil {
		return result, err
	}
	for _, permission := range all {
		result.Permissions = append(result.Permissions, GrantablePermission{Permission: permission, Allowed: a.held[permission.ID]})
	}
	return result, nil
}

func unique(ids []uint) []uint {
	seen := make(map[uint]bool, len(ids))
	result := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id != 0 && !seen[id] {
			seen[id] = true
			result = append(result, id)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

// checkAccess validates assignment IDs and the actor's authority over them.
func checkAccess(ctx context.Context, a *authority, roles contracts.RoleRepository, permissions contracts.PermissionRepository, access contracts.UserAccess) (contracts.UserAccess, error) {
	access.RoleIDs = unique(access.RoleIDs)
	access.PermissionIDs = unique(access.PermissionIDs)
	if len(access.RoleIDs) > 0 {
		found, err := roles.FindByIDs(ctx, access.RoleIDs)
		if err != nil {
			return access, err
		}
		if len(found) != len(access.RoleIDs) {
			return access, ErrInvalidAccess
		}
		for _, role := range found {
			if !a.covers(role.Permissions) {
				return access, ErrPrivilegeEscalation
			}
		}
	}
	if err := checkPermissions(ctx, a, permissions, access.PermissionIDs); err != nil {
		return access, err
	}
	return access, nil
}

func checkPermissions(ctx context.Context, a *authority, permissions contracts.PermissionRepository, ids []uint) error {
	if len(ids) == 0 {
		return nil
	}
	found, err := permissions.FindByIDs(ctx, ids)
	if err != nil {
		return err
	}
	if len(found) != len(ids) {
		return ErrInvalidAccess
	}
	if !a.covers(found) {
		return ErrPrivilegeEscalation
	}
	return nil
}
