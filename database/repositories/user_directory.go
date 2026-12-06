package repositories

import (
	"context"
	"time"

	coredatabase "github.com/gorazana/core/database"

	contractsorm "github.com/goravel/framework/contracts/database/orm"
	frameworkdb "github.com/goravel/framework/database/db"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

var _ contracts.UserDirectory = (*Users)(nil)

func (*Users) query(ctx context.Context) contractsorm.Query {
	return facades.Orm().WithContext(persistenceContext(ctx)).Query()
}

func (r *Users) Search(ctx context.Context, query contracts.UserQuery) (contracts.UserPage, error) {
	builder := r.query(ctx).Model(&entities.User{}).With("Roles")
	if query.Search != "" {
		pattern := coredatabase.LikePattern(query.Search)
		builder = builder.Where("(LOWER(name) LIKE ? "+coredatabase.LikeEscape+" OR LOWER(email) LIKE ? "+coredatabase.LikeEscape+")", pattern, pattern)
	}
	if query.RoleID != 0 {
		builder = builder.Where("id IN (SELECT user_id FROM role_user WHERE role_id = ?)", query.RoleID)
	}
	if query.Status != "" {
		builder = builder.Where("COALESCE(status, 'active') = ?", query.Status)
	}
	var records []entities.User
	var total int64
	if err := builder.Order(userOrder(query.Sort)).Paginate(query.Page, query.PerPage, &records, &total); err != nil {
		return contracts.UserPage{}, err
	}
	page := contracts.UserPage{Total: total, Users: make([]domain.User, 0, len(records))}
	for i := range records {
		page.Users = append(page.Users, *mappers.UserToDomain(&records[i]))
	}
	return page, nil
}

func (r *Users) Get(ctx context.Context, id uint) (*domain.User, error) {
	var records []entities.User
	if err := r.query(ctx).With("Roles.Permissions").With("Permissions").Where("id = ?", id).Limit(1).Get(&records); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, contracts.ErrUserNotFound
	}
	return mappers.UserToDomain(&records[0]), nil
}

func (r *Users) GetMany(ctx context.Context, ids []uint) ([]domain.User, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var records []entities.User
	if err := r.query(ctx).With("Roles.Permissions").With("Permissions").WhereIn("id", anyIDs(ids)).Get(&records); err != nil {
		return nil, err
	}
	users := make([]domain.User, 0, len(records))
	for i := range records {
		users = append(users, *mappers.UserToDomain(&records[i]))
	}
	return users, nil
}

func (r *Users) EmailTaken(ctx context.Context, email string, exceptID uint) (bool, error) {
	return r.query(ctx).Model(&entities.User{}).Where("email = ? AND id <> ?", email, exceptID).Exists()
}

func (r *Users) CreateWithAccess(ctx context.Context, user *domain.User, access contracts.UserAccess) error {
	defer grantsChanged(ctx)
	return facades.Orm().WithContext(persistenceContext(ctx)).Transaction(func(tx contractsorm.Query) error {
		entity := mappers.UserToEntity(user)
		if err := tx.Create(entity); err != nil {
			return err
		}
		user.ID, user.CreatedAt, user.UpdatedAt = entity.ID, entity.CreatedAt, entity.UpdatedAt
		return replaceUserAccess(tx, entity.ID, access)
	})
}

func (r *Users) UpdateWithAccess(ctx context.Context, user *domain.User, access contracts.UserAccess) error {
	defer grantsChanged(ctx)
	return facades.Orm().WithContext(persistenceContext(ctx)).Transaction(func(tx contractsorm.Query) error {
		values := map[string]any{"name": user.Name, "email": user.Email, "updated_by": user.UpdatedBy, "updated_at": time.Now()}
		if user.Status != "" {
			values["status"] = user.Status
		}
		result, err := tx.Model(&entities.User{}).Where("id = ?", user.ID).Update(values)
		if err != nil {
			return err
		}
		if result.RowsAffected == 0 {
			return contracts.ErrUserNotFound
		}
		return replaceUserAccess(tx, user.ID, access)
	})
}

func replaceUserAccess(tx contractsorm.Query, userID uint, access contracts.UserAccess) error {
	if _, err := tx.Where("user_id = ?", userID).Delete(&entities.RoleUser{}); err != nil {
		return err
	}
	if _, err := tx.Where("user_id = ?", userID).Delete(&entities.PermissionUser{}); err != nil {
		return err
	}
	// SQLite connections do not enforce foreign keys here, so every target
	// must exist inside the transaction before any grant row is written.
	roleIDs, permissionIDs := uniqueIDs(access.RoleIDs), uniqueIDs(access.PermissionIDs)
	if len(roleIDs) > 0 {
		count, err := tx.Model(&entities.Role{}).WhereIn("id", anyIDs(roleIDs)).Count()
		if err != nil {
			return err
		}
		if count != int64(len(roleIDs)) {
			return contracts.ErrRoleNotFound
		}
	}
	if len(permissionIDs) > 0 {
		count, err := tx.Model(&entities.Permission{}).WhereIn("id", anyIDs(permissionIDs)).Count()
		if err != nil {
			return err
		}
		if count != int64(len(permissionIDs)) {
			return contracts.ErrPermissionNotFound
		}
	}
	access = contracts.UserAccess{RoleIDs: roleIDs, PermissionIDs: permissionIDs}
	if len(access.RoleIDs) > 0 {
		rows := make([]entities.RoleUser, 0, len(access.RoleIDs))
		for _, id := range access.RoleIDs {
			rows = append(rows, entities.RoleUser{RoleID: id, UserID: userID})
		}
		if err := tx.Create(&rows); err != nil {
			return err
		}
	}
	if len(access.PermissionIDs) > 0 {
		rows := make([]entities.PermissionUser, 0, len(access.PermissionIDs))
		for _, id := range access.PermissionIDs {
			rows = append(rows, entities.PermissionUser{PermissionID: id, UserID: userID})
		}
		if err := tx.Create(&rows); err != nil {
			return err
		}
	}
	return nil
}

func (r *Users) UpdatePassword(ctx context.Context, id uint, hash string, updatedBy uint, changeRequired bool) error {
	defer grantsChanged(ctx)
	result, err := r.query(ctx).Model(&entities.User{}).Where("id = ?", id).Update(map[string]any{
		"password": hash, "password_changed_at": time.Now(), "updated_by": updatedBy, "updated_at": time.Now(),
		"password_change_required": changeRequired,
	})
	if err != nil {
		return err
	}
	if result.RowsAffected == 0 {
		return contracts.ErrUserNotFound
	}
	// A new password ends every signed-in session in the index; the caller
	// signs the current browser in again when it should stay.
	return endSessions(r.query(ctx), []uint{id}, contracts.EndedPasswordChanged)
}

// PasswordChangeRequired reads only the must-change flag of one account.
func (r *Users) PasswordChangeRequired(ctx context.Context, id uint) (bool, error) {
	var rows []entities.User
	if err := r.query(ctx).Select("id", "password_change_required").Where("id = ?", id).Limit(1).Get(&rows); err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, contracts.ErrUserNotFound
	}
	return rows[0].PasswordChangeRequired, nil
}

// endSessions closes the open session index entries of the listed accounts.
var _ contracts.PasswordRehasher = (*Users)(nil)

// RehashPassword swaps the stored hash only while it still equals current,
// so a concurrent password change always wins. It is not a password change.
func (r *Users) RehashPassword(ctx context.Context, id uint, current, replacement string) error {
	result, err := r.query(ctx).Model(&entities.User{}).Where("id = ? AND password = ?", id, current).Update("password", replacement)
	if err != nil {
		return err
	}
	if result.RowsAffected == 0 {
		return contracts.ErrUserNotFound
	}
	// Other sessions' credential stamps were derived from the old hash.
	return endSessions(r.query(ctx), []uint{id}, contracts.EndedRehashed)
}

func endSessions(query contractsorm.Query, ids []uint, reason string) error {
	_, err := query.Table("account_sessions").WhereIn("user_id", anyIDs(ids)).Where("ended_at IS NULL").
		Update(map[string]any{"ended_at": time.Now().UTC().UnixMilli(), "ended_reason": reason})
	return err
}

// Delete removes the account and its grants explicitly, because SQLite
// connections do not necessarily enforce the cascading foreign keys.
func (r *Users) Delete(ctx context.Context, id uint) error {
	defer grantsChanged(ctx)
	return facades.Orm().WithContext(persistenceContext(ctx)).Transaction(func(tx contractsorm.Query) error {
		// Match avatar mutation lock order before deleting its content.
		if _, err := tx.Table("users").Where("id = ?", id).Update("status", frameworkdb.Raw("status")); err != nil {
			return err
		}
		if _, err := tx.Where("user_id = ?", id).Delete(&entities.RoleUser{}); err != nil {
			return err
		}
		if _, err := tx.Where("user_id = ?", id).Delete(&entities.PermissionUser{}); err != nil {
			return err
		}
		for _, table := range []string{"account_sessions", "account_tokens", "account_avatars"} {
			if _, err := tx.Table(table).Where("user_id = ?", id).Delete(); err != nil {
				return err
			}
		}
		result, err := tx.Where("id = ?", id).Delete(&entities.User{})
		if err != nil {
			return err
		}
		if result.RowsAffected == 0 {
			return contracts.ErrUserNotFound
		}
		return nil
	})
}

func (r *Users) SetStatus(ctx context.Context, ids []uint, status string, updatedBy uint) error {
	defer grantsChanged(ctx)
	if len(ids) == 0 {
		return nil
	}
	if _, err := r.query(ctx).Model(&entities.User{}).WhereIn("id", anyIDs(ids)).Update(map[string]any{
		"status": status, "updated_by": updatedBy, "updated_at": time.Now(),
	}); err != nil {
		return err
	}
	if status == domain.StatusActive {
		return nil
	}
	return endSessions(r.query(ctx), ids, contracts.EndedDeactivated)
}

// AddRole inserts only missing assignments, so existing access is untouched.
func (r *Users) AddRole(ctx context.Context, ids []uint, roleID uint) error {
	defer grantsChanged(ctx)
	return facades.Orm().WithContext(persistenceContext(ctx)).Transaction(func(tx contractsorm.Query) error {
		var existing []entities.RoleUser
		if err := tx.Where("role_id = ?", roleID).WhereIn("user_id", anyIDs(ids)).Get(&existing); err != nil {
			return err
		}
		held := make(map[uint]bool, len(existing))
		for _, row := range existing {
			held[row.UserID] = true
		}
		var rows []entities.RoleUser
		for _, id := range ids {
			if !held[id] {
				rows = append(rows, entities.RoleUser{RoleID: roleID, UserID: id})
				held[id] = true
			}
		}
		if len(rows) == 0 {
			return nil
		}
		return tx.Create(&rows)
	})
}

func (r *Users) RecordSignIn(ctx context.Context, id uint, at time.Time) error {
	_, err := r.query(ctx).Model(&entities.User{}).Where("id = ?", id).Update("last_sign_in_at", at)
	return err
}

func (r *Users) Count(ctx context.Context) (int64, error) {
	return r.query(ctx).Model(&entities.User{}).Count()
}

func (r *Users) Recent(ctx context.Context, limit int) ([]domain.User, error) {
	var records []entities.User
	if err := r.query(ctx).Order("created_at desc").Order("id desc").Limit(limit).Get(&records); err != nil {
		return nil, err
	}
	users := make([]domain.User, 0, len(records))
	for i := range records {
		users = append(users, *mappers.UserToDomain(&records[i]))
	}
	return users, nil
}

func uniqueIDs(ids []uint) []uint {
	seen := make(map[uint]bool, len(ids))
	out := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id != 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
