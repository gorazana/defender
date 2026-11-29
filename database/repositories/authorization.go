package repositories

import (
	"context"
	"slices"

	"github.com/gorazana/core/authz/permissionset"
	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
)

type Authorization struct{}

func NewAuthorization() *Authorization { return &Authorization{} }

var _ corecontracts.PermissionChecker = (*Authorization)(nil)
var _ corecontracts.PermissionBatch = (*Authorization)(nil)
var _ corecontracts.TenantTransactionPermissionChecker = (*Authorization)(nil)

func (*Authorization) AllowsInTenantTransaction(ctx context.Context, transaction corecontracts.TenantTransaction, userID uint, permissions ...string) (bool, error) {
	tx, ok := transaction.(coredatabase.TenantDB)
	scope, scoped := corecontracts.TenantScopeFrom(ctx)
	if !ok || !scoped || tx.TenantID != scope.TenantID {
		return false, coredatabase.ErrScopeChanged
	}
	if transactionScope, ok := corecontracts.TenantScopeFrom(tx.Context()); !ok || transactionScope != scope {
		return false, coredatabase.ErrScopeChanged
	}
	if corecontracts.IdentityKindOf(userID) != corecontracts.IdentityHuman || len(permissions) == 0 {
		return false, nil
	}
	checker := &MemberAuthorization{&memberDatabase{db: tx}}
	grants, err := checker.Permissions(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, permission := range permissions {
		if !slices.Contains(grants, permission) {
			return false, nil
		}
	}
	return true, nil
}

// Allows answers from the request's or job attempt's permission set when
// one is installed (PERF-F4): one Permissions lookup per actor and realm until
// a grant write calls permissionset.Forget. Without one (console, seeders) it
// checks the single permission.
func (a *Authorization) Allows(ctx context.Context, userID uint, permission string) (bool, error) {
	if cache := permissionset.From(ctx); cache != nil {
		return cache.Allows(ctx, userID, permission, a.Permissions)
	}
	if _, ok := corecontracts.TenantScopeFrom(ctx); ok {
		_, _, _, checker, err := NewMemberRepositories(ctx)
		if err != nil {
			return false, err
		}
		return checker.Allows(ctx, userID, permission)
	}
	if userID == 0 || permission == "" {
		return false, nil
	}
	// Join users as well: dangling grants must never authorize a deleted or
	// deactivated account.
	direct, err := facades.Orm().WithContext(persistenceContext(ctx)).Query().Model(&entities.Permission{}).
		Join("JOIN permission_user ON permission_user.permission_id = permissions.id").
		Join("JOIN users ON users.id = permission_user.user_id").
		Where("users.id = ? AND permissions.name = ? AND COALESCE(users.status, 'active') = 'active'", userID, permission).Exists()
	if err != nil || direct {
		return direct, err
	}
	return facades.Orm().WithContext(persistenceContext(ctx)).Query().Model(&entities.Permission{}).
		Join("JOIN permission_role ON permission_role.permission_id = permissions.id").
		Join("JOIN role_user ON role_user.role_id = permission_role.role_id").
		Join("JOIN users ON users.id = role_user.user_id").
		Where("users.id = ? AND permissions.name = ? AND COALESCE(users.status, 'active') = 'active'", userID, permission).Exists()
}

// Permissions returns the names of every permission an active account holds
// directly or through a role, in the tenant in ctx or else the landlord realm,
// in one statement. Dangling grants never count.
func (*Authorization) Permissions(ctx context.Context, userID uint) ([]string, error) {
	if _, ok := corecontracts.TenantScopeFrom(ctx); ok {
		_, _, _, checker, err := NewMemberRepositories(ctx)
		if err != nil {
			return nil, err
		}
		return checker.Permissions(ctx, userID)
	}
	if userID == 0 {
		return nil, nil
	}
	const active = "users.id = ? AND COALESCE(users.status, 'active') = 'active'"
	var names []string
	err := facades.Orm().WithContext(persistenceContext(ctx)).Query().Model(&entities.Permission{}).
		Where("(permissions.id IN (SELECT permission_user.permission_id FROM permission_user"+
			" JOIN users ON users.id = permission_user.user_id WHERE "+active+")"+
			" OR permissions.id IN (SELECT permission_role.permission_id FROM permission_role"+
			" JOIN role_user ON role_user.role_id = permission_role.role_id"+
			" JOIN users ON users.id = role_user.user_id WHERE "+active+"))", userID, userID).
		Pluck("name", &names)
	return names, err
}

// AllowsEach is Allows for several users (PERF-F15a, PA-13). Users whose
// set the request's or job attempt's permission cache already holds are
// answered from it (Peek: nothing is loaded into or stored in the cache);
// the rest are read together, one statement per 500 IDs, in the tenant in
// ctx or else the landlord realm. Active accounts with a direct or role
// grant only; dangling grants never count.
func (a *Authorization) AllowsEach(ctx context.Context, users []uint, permission string) (map[uint]bool, error) {
	out := map[uint]bool{}
	if permission == "" {
		return out, nil
	}
	cache := permissionset.From(ctx)
	rest := make([]uint, 0, len(users))
	seen := make(map[uint]bool, len(users))
	for _, id := range users {
		if id == 0 || seen[id] {
			continue
		}
		seen[id] = true
		if allowed, found := cache.Peek(ctx, id, permission); found {
			out[id] = allowed
			continue
		}
		rest = append(rest, id)
	}
	if len(rest) == 0 {
		return out, nil
	}
	var found map[uint]bool
	var err error
	if _, ok := corecontracts.TenantScopeFrom(ctx); ok {
		_, _, _, checker, openErr := NewMemberRepositories(ctx)
		if openErr != nil {
			return map[uint]bool{}, openErr
		}
		found, err = checker.AllowsEach(ctx, rest, permission)
	} else {
		found, err = landlordAllowsEach(ctx, rest, permission)
	}
	if err != nil {
		return map[uint]bool{}, err
	}
	for _, id := range rest {
		out[id] = found[id]
	}
	return out, nil
}

// landlordAllowsEach selects the landlord accounts among ids that are active
// and hold permission directly or through a role.
func landlordAllowsEach(ctx context.Context, ids []uint, permission string) (map[uint]bool, error) {
	const direct = "EXISTS (SELECT 1 FROM permission_user JOIN permissions ON permissions.id = permission_user.permission_id" +
		" WHERE permission_user.user_id = users.id AND permissions.name = ?)"
	const viaRole = "EXISTS (SELECT 1 FROM role_user JOIN permission_role ON permission_role.role_id = role_user.role_id" +
		" JOIN permissions ON permissions.id = permission_role.permission_id" +
		" WHERE role_user.user_id = users.id AND permissions.name = ?)"
	out := map[uint]bool{}
	for start := 0; start < len(ids); start += allowsChunk {
		chunk := ids[start:min(start+allowsChunk, len(ids))]
		var found []uint
		if err := facades.Orm().WithContext(persistenceContext(ctx)).Query().Table("users").WhereIn("users.id", anyIDs(chunk)).
			Where("COALESCE(users.status, 'active') = 'active'").
			Where("("+direct+" OR "+viaRole+")", permission, permission).
			Pluck("users.id", &found); err != nil {
			return nil, err
		}
		for _, id := range found {
			out[id] = true
		}
	}
	return out, nil
}
