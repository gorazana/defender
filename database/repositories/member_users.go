package repositories

import (
	"context"
	"errors"
	"time"

	frameworkdb "github.com/goravel/framework/database/db"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

type MemberUsers struct{ *memberDatabase }

var _ contracts.UserRepository = (*MemberUsers)(nil)
var _ contracts.UserDirectory = (*MemberUsers)(nil)

func (r *MemberUsers) EmailExists(ctx context.Context, email string) (bool, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return false, scopeErr
	}
	return r.EmailTaken(ctx, email, 0)
}
func (r *MemberUsers) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	users, err := r.load("email = ?", []any{email}, "", 0, 0)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, contracts.ErrUserNotFound
	}
	return &users[0], nil
}
func (r *MemberUsers) FindByID(ctx context.Context, id uint) (*domain.User, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	return r.Get(ctx, id)
}
func (r *MemberUsers) Create(ctx context.Context, u *domain.User) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	return r.CreateWithAccess(ctx, u, contracts.UserAccess{})
}
func (r *MemberUsers) Get(ctx context.Context, id uint) (*domain.User, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	users, err := r.load("id = ?", []any{id}, "", 0, 0)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, contracts.ErrUserNotFound
	}
	return &users[0], nil
}
func (r *MemberUsers) GetMany(ctx context.Context, ids []uint) ([]domain.User, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	ids = memberUnique(ids)
	if len(ids) == 0 {
		return nil, nil
	}
	return r.load("id IN ?", []any{ids}, "id", 0, 0)
}

// Credential returns only what session validation needs: whether the account
// may hold a session and its current password hash, without loading grants.
// Callers must never expose either value.
func (r *MemberUsers) Credential(ctx context.Context, id uint) (active bool, passwordHash string, err error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return false, "", scopeErr
	}
	var rows []entities.MemberUser
	if err := r.db.Query().Model(&entities.MemberUser{}).Select("status", "password").Where("id = ?", id).Limit(1).Find(&rows); err != nil {
		return false, "", err
	}
	if len(rows) == 0 {
		return false, "", contracts.ErrUserNotFound
	}
	user := domain.User{Status: rows[0].Status}
	return user.Active(), rows[0].Password, nil
}
func (r *MemberUsers) EmailTaken(ctx context.Context, email string, exceptID uint) (bool, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return false, scopeErr
	}
	n, err := r.db.Query().Model(&entities.MemberUser{}).Where("email = ? AND id <> ?", email, exceptID).Count()
	return n > 0, err
}
func (r *MemberUsers) Count(ctx context.Context) (int64, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return 0, scopeErr
	}
	return r.db.Query().Model(&entities.MemberUser{}).Count()
}
func (r *MemberUsers) Recent(ctx context.Context, limit int) ([]domain.User, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	if limit < 1 {
		limit = 5
	}
	return r.load("", nil, "created_at DESC, id DESC", limit, 0)
}
func (r *MemberUsers) Search(ctx context.Context, q contracts.UserQuery) (contracts.UserPage, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return contracts.UserPage{}, scopeErr
	}
	where := ""
	args := []any{}
	and := func(clause string, values ...any) {
		if where != "" {
			where += " AND "
		}
		where += clause
		args = append(args, values...)
	}
	if q.Search != "" {
		and("(LOWER(name) LIKE ? "+coredatabase.LikeEscape+" OR LOWER(email) LIKE ? "+coredatabase.LikeEscape+")", coredatabase.LikePattern(q.Search), coredatabase.LikePattern(q.Search))
	}
	if q.RoleID != 0 {
		// The subquery qualifies its own tenant_id.
		and("id IN (SELECT user_id FROM "+r.db.Name("member_role_user")+" WHERE tenant_id = ? AND role_id = ?)", r.db.Tenant(), q.RoleID)
	}
	if q.Status != "" {
		and("COALESCE(status, 'active') = ?", q.Status)
	}
	count := r.db.Query().Model(&entities.MemberUser{})
	if where != "" {
		count = count.Where(where, args...)
	}
	n, err := count.Count()
	if err != nil {
		return contracts.UserPage{}, err
	}
	if q.Page < 1 {
		q.Page = 1
	}
	if q.PerPage < 1 {
		q.PerPage = 20
	}
	users, err := r.load(where, args, userOrder(q.Sort), q.PerPage, (q.Page-1)*q.PerPage)
	return contracts.UserPage{Users: users, Total: n}, err
}
func (r *MemberUsers) load(where string, args []any, order string, limit, offset int) ([]domain.User, error) {
	query := r.db.Query().Model(&entities.MemberUser{})
	if where != "" {
		query = query.Where(where, args...)
	}
	if order != "" {
		query = query.Order(order)
	}
	if limit > 0 {
		query = query.Limit(limit).Offset(offset)
	}
	var rows []entities.MemberUser
	if err := query.Find(&rows); err != nil {
		return nil, err
	}
	out := make([]domain.User, 0, len(rows))
	for _, row := range rows {
		out = append(out, mappers.MemberUserToDomain(row))
	}
	if err := r.hydrateGrants(out); err != nil {
		return nil, err
	}
	return out, nil
}
func (r *MemberUsers) hydrateGrants(users []domain.User) error {
	if len(users) == 0 {
		return nil
	}
	// Only the roles and permissions these users hold, without member counts
	// (PERF-F5); above 500 distinct IDs the whole catalogue is read instead.
	// Bound IN parameters below SQLite/PostgreSQL limits even for exports.
	for start := 0; start < len(users); start += 500 {
		end := min(start+500, len(users))
		batch := users[start:end]
		positions := map[uint]int{}
		ids := make([]any, len(batch))
		roleIDs := make([]map[uint]bool, len(batch))
		permissionIDs := make([]map[uint]bool, len(batch))
		for i := range batch {
			positions[batch[i].ID] = i
			ids[i] = batch[i].ID
			roleIDs[i] = map[uint]bool{}
			permissionIDs[i] = map[uint]bool{}
		}
		var held []entities.MemberRoleUser
		if err := r.db.Query().Model(&entities.MemberRoleUser{}).WhereIn("user_id", ids).Find(&held); err != nil {
			return err
		}
		for _, grant := range held {
			if i, ok := positions[grant.UserID]; ok {
				roleIDs[i][grant.RoleID] = true
			}
		}
		var direct []entities.MemberPermissionUser
		if err := r.db.Query().Model(&entities.MemberPermissionUser{}).WhereIn("user_id", ids).Find(&direct); err != nil {
			return err
		}
		for _, grant := range direct {
			if i, ok := positions[grant.UserID]; ok {
				permissionIDs[i][grant.PermissionID] = true
			}
		}
		heldRoles, heldPermissions := []uint{}, []uint{}
		for _, grant := range held {
			heldRoles = append(heldRoles, grant.RoleID)
		}
		for _, grant := range direct {
			heldPermissions = append(heldPermissions, grant.PermissionID)
		}
		heldRoles, heldPermissions = memberUnique(heldRoles), memberUnique(heldPermissions)
		if len(heldRoles) > 500 {
			heldRoles = nil
		}
		roles, err := (&MemberRoles{r.memberDatabase}).list(r.db, heldRoles, false)
		if err != nil {
			return err
		}
		var permissions []domain.Permission
		if len(heldPermissions) > 500 {
			permissions, err = (&MemberPermissions{r.memberDatabase}).all(r.db)
		} else {
			permissions, err = (&MemberPermissions{r.memberDatabase}).some(r.db, heldPermissions)
		}
		if err != nil {
			return err
		}
		for i := range batch {
			for _, role := range roles {
				if roleIDs[i][role.ID] {
					batch[i].Roles = append(batch[i].Roles, role.Role)
				}
			}
			for _, permission := range permissions {
				if permissionIDs[i][permission.ID] {
					batch[i].Permissions = append(batch[i].Permissions, permission)
				}
			}
		}
	}
	return nil
}
func (r *MemberUsers) CreateWithAccess(ctx context.Context, u *domain.User, access contracts.UserAccess) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	now := time.Now().UTC()
	id, err := r.insertID(&entities.MemberUser{}, func(id uint) error {
		return r.transaction(func(tx coredatabase.Tx) error {
			account := *u
			account.ID = id
			entity := mappers.MemberUserToEntity(tx.Tenant(), account, now)
			if err := tx.Create(&entity); err != nil {
				return err
			}
			return replaceAccess(tx, id, access)
		})
	})
	if err == nil {
		u.ID, u.CreatedAt, u.UpdatedAt = id, now, now
	}
	return err
}
func (r *MemberUsers) UpdateWithAccess(ctx context.Context, u *domain.User, access contracts.UserAccess) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	return r.transaction(func(tx coredatabase.Tx) error {
		if err := lockSSOPolicy(tx); err != nil {
			return err
		}
		status := u.Status
		if status == "" {
			status = domain.StatusActive
		}
		res, err := tx.Query().Model(&entities.MemberUser{}).Where("id = ?", u.ID).Update(map[string]any{
			"name": u.Name, "email": u.Email, "status": status, "updated_by": u.UpdatedBy, "updated_at": time.Now().UTC()})
		if err != nil {
			return err
		}
		if err := affected(res.RowsAffected, contracts.ErrUserNotFound); err != nil {
			return err
		}
		if err := replaceAccess(tx, u.ID, access); err != nil {
			return err
		}
		return preserveBreakGlass(tx)
	})
}

// replaceAccess replaces a tenant account's roles and direct permissions;
// every grant target must exist in the same tenant.
func replaceAccess(tx coredatabase.Tx, id uint, a contracts.UserAccess) error {
	if _, err := tx.Query().Model(&entities.MemberRoleUser{}).Where("user_id = ?", id).Delete(); err != nil {
		return err
	}
	roles := []entities.MemberRoleUser{}
	for _, grant := range memberUnique(a.RoleIDs) {
		found, err := exists(tx, &entities.MemberRole{}, grant)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("tenant grant target does not exist")
		}
		roles = append(roles, entities.MemberRoleUser{Owned: coredatabase.Owned{TenantID: tx.Tenant()}, RoleID: grant, UserID: id})
	}
	if err := createAll(tx, roles); err != nil {
		return err
	}
	if _, err := tx.Query().Model(&entities.MemberPermissionUser{}).Where("user_id = ?", id).Delete(); err != nil {
		return err
	}
	permissions := []entities.MemberPermissionUser{}
	for _, grant := range memberUnique(a.PermissionIDs) {
		found, err := exists(tx, &entities.MemberPermission{}, grant)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("tenant grant target does not exist")
		}
		permissions = append(permissions, entities.MemberPermissionUser{Owned: coredatabase.Owned{TenantID: tx.Tenant()}, PermissionID: grant, UserID: id})
	}
	return createAll(tx, permissions)
}
func (r *MemberUsers) UpdatePassword(ctx context.Context, id uint, hash string, updatedBy uint, changeRequired bool) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	now := time.Now().UTC()
	res, err := r.db.Query().Model(&entities.MemberUser{}).Where("id = ?", id).Update(map[string]any{
		"password": hash, "password_changed_at": now, "updated_at": now, "updated_by": updatedBy, "password_change_required": changeRequired})
	if err != nil {
		return err
	}
	if err := affected(res.RowsAffected, contracts.ErrUserNotFound); err != nil {
		return err
	}
	// A new password ends every signed-in session in the index.
	return endMemberSessions(r.db, []uint{id}, contracts.EndedPasswordChanged)
}

// PasswordChangeRequired reads only the must-change flag of one tenant account.
func (r *MemberUsers) PasswordChangeRequired(ctx context.Context, id uint) (bool, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return false, scopeErr
	}
	var rows []entities.MemberUser
	if err := r.db.Query().Model(&entities.MemberUser{}).Select("password_change_required").Where("id = ?", id).Limit(1).Find(&rows); err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, contracts.ErrUserNotFound
	}
	return rows[0].PasswordChangeRequired, nil
}

var _ contracts.PasswordRehasher = (*MemberUsers)(nil)

// RehashPassword swaps the stored hash only while it still equals current,
// so a concurrent password change always wins. It is not a password change.
func (r *MemberUsers) RehashPassword(ctx context.Context, id uint, current, replacement string) error {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	res, err := r.db.Query().Model(&entities.MemberUser{}).Where("id = ? AND password = ?", id, current).Update("password", replacement)
	if err != nil {
		return err
	}
	if err := affected(res.RowsAffected, contracts.ErrUserNotFound); err != nil {
		return err
	}
	// Other sessions' credential stamps were derived from the old hash.
	return endMemberSessions(r.db, []uint{id}, contracts.EndedRehashed)
}

// endMemberSessions closes the open session index entries of the listed accounts.
func endMemberSessions(t coredatabase.Tx, ids []uint, reason string) error {
	_, err := t.Query().Model(&entities.MemberAccountSession{}).Where("ended_at IS NULL").WhereIn("user_id", anyIDs(ids)).
		Update(map[string]any{"ended_at": time.Now().UTC().UnixMilli(), "ended_reason": reason})
	return err
}
func (r *MemberUsers) Delete(ctx context.Context, id uint) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	return r.transaction(func(tx coredatabase.Tx) error {
		if err := lockSSOPolicy(tx); err != nil {
			return err
		}
		if _, err := tx.Table("member_users").Where("id = ?", id).Update("status", frameworkdb.Raw("status")); err != nil {
			return err
		}
		for _, grants := range []ownedRow{&entities.MemberRoleUser{}, &entities.MemberPermissionUser{}, &entities.MemberAccountAvatar{}, &entities.MemberPersonAccount{}} {
			if _, err := tx.Query().Model(grants).Where("user_id = ?", id).Delete(grants); err != nil {
				return err
			}
		}
		if _, err := tx.Query().Model(&entities.MemberAccountSession{}).Where("user_id = ?", id).Delete(&entities.MemberAccountSession{}); err != nil {
			return err
		}
		if _, err := tx.Query().Model(&entities.MemberAccountToken{}).Where("user_id = ?", id).Delete(&entities.MemberAccountToken{}); err != nil {
			return err
		}
		res, err := tx.Query().Model(&entities.MemberUser{}).Where("id = ?", id).Delete(&entities.MemberUser{})
		if err != nil {
			return err
		}
		if err := affected(res.RowsAffected, contracts.ErrUserNotFound); err != nil {
			return err
		}
		return preserveBreakGlass(tx)
	})
}

func (r *MemberUsers) SetStatus(ctx context.Context, ids []uint, status string, updatedBy uint) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	ids = memberUnique(ids)
	if len(ids) == 0 {
		return nil
	}
	return r.transaction(func(tx coredatabase.Tx) error {
		if err := lockSSOPolicy(tx); err != nil {
			return err
		}
		if _, err := tx.Query().Model(&entities.MemberUser{}).WhereIn("id", anyIDs(ids)).Update(map[string]any{
			"status": status, "updated_by": updatedBy, "updated_at": time.Now().UTC()}); err != nil {
			return err
		}
		if status == domain.StatusActive {
			return nil
		}
		if err := endMemberSessions(tx, ids, contracts.EndedDeactivated); err != nil {
			return err
		}
		return preserveBreakGlass(tx)
	})
}

// AddRole inserts only missing assignments, so existing access is untouched.
func (r *MemberUsers) AddRole(ctx context.Context, ids []uint, roleID uint) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	return r.transaction(func(tx coredatabase.Tx) error {
		found, err := exists(tx, &entities.MemberRole{}, roleID)
		if err != nil {
			return err
		}
		if !found {
			return contracts.ErrRoleNotFound
		}
		ids = memberUnique(ids)
		if len(ids) == 0 {
			return nil
		}
		var current []entities.MemberRoleUser
		if err := tx.Query().Model(&entities.MemberRoleUser{}).Where("role_id = ?", roleID).WhereIn("user_id", anyIDs(ids)).Find(&current); err != nil {
			return err
		}
		held := map[uint]bool{}
		for _, grant := range current {
			held[grant.UserID] = true
		}
		rows := []entities.MemberRoleUser{}
		for _, id := range ids {
			if !held[id] {
				rows = append(rows, entities.MemberRoleUser{Owned: coredatabase.Owned{TenantID: tx.Tenant()}, RoleID: roleID, UserID: id})
			}
		}
		return createAll(tx, rows)
	})
}

func (r *MemberUsers) RecordSignIn(ctx context.Context, id uint, at time.Time) error {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	_, err := r.db.Query().Model(&entities.MemberUser{}).Where("id = ?", id).Update("last_sign_in_at", at.UTC())
	return err
}
