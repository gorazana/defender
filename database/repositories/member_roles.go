package repositories

import (
	"context"
	"errors"
	"time"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

type MemberRoles struct{ *memberDatabase }

var _ contracts.RoleRepository = (*MemberRoles)(nil)

// rolePermission is one permission of a role, read through the pivot.
type rolePermission struct {
	RoleID uint `gorm:"column:role_id"`
	entities.MemberPermission
}

type roleCount struct {
	RoleID uint  `gorm:"column:role_id"`
	Total  int64 `gorm:"column:total"`
}

func (r *MemberRoles) List(ctx context.Context) ([]contracts.RoleSummary, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	return r.list(r.db, nil, true)
}

// list reads roles with their permissions, and their member counts when
// withCounts is set, in at most three queries whatever the number of roles.
// Nil ids reads every role; otherwise only those IDs (none for an empty
// slice, without a query).
func (r *MemberRoles) list(t coredatabase.TenantDB, ids []uint, withCounts bool) ([]contracts.RoleSummary, error) {
	if ids != nil && len(ids) == 0 {
		return []contracts.RoleSummary{}, nil
	}
	var rows []entities.MemberRole
	query := t.Model(&entities.MemberRole{})
	if ids != nil {
		query = query.WhereIn("id", anyIDs(ids))
	}
	if err := query.Order("display_name, name").Find(&rows); err != nil {
		return nil, err
	}
	out := make([]contracts.RoleSummary, 0, len(rows))
	if len(rows) == 0 {
		return out, nil
	}
	positions := map[uint]int{}
	for i, row := range rows {
		role := mappers.MemberRoleToDomain(row)
		role.Permissions = []domain.Permission{}
		out = append(out, contracts.RoleSummary{Role: role})
		positions[row.ID] = i
	}
	pr, p := t.Name("member_permission_role"), t.Name("member_permissions")
	var grants []rolePermission
	grantQuery := t.Table("member_permission_role").
		Join("JOIN "+p+" ON "+p+".tenant_id = "+pr+".tenant_id AND "+p+".id = "+pr+".permission_id").
		Select(pr+".role_id AS role_id", p+".id AS id", p+".name AS name", p+".module AS module", p+".description AS description", p+".created_at AS created_at", p+".updated_at AS updated_at")
	if ids != nil {
		grantQuery = grantQuery.WhereIn(pr+".role_id", anyIDs(ids))
	}
	if err := grantQuery.Order(p + ".name").Scan(&grants); err != nil {
		return nil, err
	}
	for _, grant := range grants {
		if i, ok := positions[grant.RoleID]; ok {
			out[i].Permissions = append(out[i].Permissions, mappers.MemberPermissionToDomain(grant.MemberPermission))
		}
	}
	if !withCounts {
		return out, nil
	}
	// Joined to users so dangling assignments never count.
	ru, u := t.Name("member_role_user"), t.Name("member_users")
	var counts []roleCount
	if err := t.Table("member_role_user").
		Join("JOIN "+u+" ON "+u+".tenant_id = "+ru+".tenant_id AND "+u+".id = "+ru+".user_id").
		Select(ru+".role_id AS role_id", "COUNT(*) AS total").Group(ru + ".role_id").Scan(&counts); err != nil {
		return nil, err
	}
	for _, count := range counts {
		if i, ok := positions[count.RoleID]; ok {
			out[i].Users = count.Total
		}
	}
	return out, nil
}
func (r *MemberRoles) rolePermissions(id uint) ([]domain.Permission, error) {
	p, pr := r.db.Name("member_permissions"), r.db.Name("member_permission_role")
	var rows []entities.MemberPermission
	if err := r.db.Table("member_permissions").
		Join("JOIN "+pr+" ON "+pr+".tenant_id = "+p+".tenant_id AND "+pr+".permission_id = "+p+".id").
		Select(p+".*").Where(pr+".role_id = ?", id).Order(p + ".name").Scan(&rows); err != nil {
		return nil, err
	}
	return mappers.MemberPermissionsToDomain(rows), nil
}
func (r *MemberRoles) Get(ctx context.Context, id uint) (*domain.Role, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	var rows []entities.MemberRole
	if err := r.db.Model(&entities.MemberRole{}).Where("id = ?", id).Limit(1).Find(&rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, contracts.ErrRoleNotFound
	}
	role := mappers.MemberRoleToDomain(rows[0])
	permissions, err := r.rolePermissions(id)
	if err != nil {
		return nil, err
	}
	role.Permissions = permissions
	return &role, nil
}
func (r *MemberRoles) NameTaken(ctx context.Context, name string) (bool, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return false, scopeErr
	}
	n, err := r.db.Model(&entities.MemberRole{}).Where("name = ?", name).Count()
	return n > 0, err
}
func (r *MemberRoles) Count(ctx context.Context) (int64, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return 0, scopeErr
	}
	return r.db.Model(&entities.MemberRole{}).Count()
}
func (r *MemberRoles) FindByIDs(ctx context.Context, ids []uint) ([]domain.Role, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, scopeErr
	}
	// Only the wanted roles, without member counts (PERF-F5).
	ids = memberUnique(ids)
	if len(ids) == 0 {
		return []domain.Role{}, nil
	}
	read := ids
	if len(read) > 500 {
		read = nil
	}
	all, err := r.list(r.db, read, false)
	if err != nil {
		return nil, err
	}
	wanted := map[uint]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	out := []domain.Role{}
	for _, role := range all {
		if wanted[role.ID] {
			out = append(out, role.Role)
		}
	}
	return out, nil
}
func (r *MemberRoles) Members(ctx context.Context, id uint, limit int) ([]domain.User, int64, error) {
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return nil, 0, scopeErr
	}
	users := &MemberUsers{r.memberDatabase}
	if limit < 1 {
		limit = 10
	}
	page, err := users.Search(ctx, contracts.UserQuery{RoleID: id, Page: 1, PerPage: limit})
	return page.Users, page.Total, err
}
func (r *MemberRoles) Create(ctx context.Context, role *domain.Role, ids []uint) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	now := time.Now().UTC()
	id, err := r.insertID(&entities.MemberRole{}, func(id uint) error {
		return r.db.Transaction(func(tx coredatabase.TenantDB) error {
			record := *role
			record.ID = id
			entity := mappers.MemberRoleToEntity(tx.TenantID, record, now)
			if err := tx.Create(&entity); err != nil {
				return err
			}
			return replacePermissions(tx, id, ids)
		})
	})
	if err == nil {
		role.ID, role.CreatedAt, role.UpdatedAt = id, now, now
	}
	return err
}
func (r *MemberRoles) Update(ctx context.Context, role *domain.Role, ids []uint) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	return r.db.Transaction(func(tx coredatabase.TenantDB) error {
		if err := lockSSOPolicy(tx); err != nil {
			return err
		}
		res, err := tx.Model(&entities.MemberRole{}).Where("id = ?", role.ID).Update(map[string]any{
			"display_name": role.DisplayName, "description": role.Description, "updated_at": time.Now().UTC()})
		if err != nil {
			return err
		}
		if err := affected(res.RowsAffected, contracts.ErrRoleNotFound); err != nil {
			return err
		}
		if err := replacePermissions(tx, role.ID, ids); err != nil {
			return err
		}
		return preserveBreakGlass(tx)
	})
}

// replacePermissions replaces a tenant role's permissions; every permission
// must exist in the same tenant.
func replacePermissions(tx coredatabase.TenantDB, id uint, ids []uint) error {
	if _, err := tx.Model(&entities.MemberPermissionRole{}).Where("role_id = ?", id).Delete(); err != nil {
		return err
	}
	rows := []entities.MemberPermissionRole{}
	for _, permission := range memberUnique(ids) {
		found, err := exists(tx, &entities.MemberPermission{}, permission)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("tenant permission does not exist")
		}
		rows = append(rows, entities.MemberPermissionRole{TenantColumn: coredatabase.TenantColumn{TenantID: tx.TenantID}, PermissionID: permission, RoleID: id})
	}
	return createAll(tx, rows)
}
func (r *MemberRoles) Delete(ctx context.Context, id uint) error {
	defer grantsChanged(ctx)
	r, scopeErr := r.at(ctx)
	if scopeErr != nil {
		return scopeErr
	}
	return r.db.Transaction(func(tx coredatabase.TenantDB) error {
		if err := lockSSOPolicy(tx); err != nil {
			return err
		}
		for _, grants := range []coredatabase.TenantOwned{&entities.MemberRoleUser{}, &entities.MemberPermissionRole{}} {
			if _, err := tx.Model(grants).Where("role_id = ?", id).Delete(grants); err != nil {
				return err
			}
		}
		res, err := tx.Model(&entities.MemberRole{}).Where("id = ?", id).Delete(&entities.MemberRole{})
		if err != nil {
			return err
		}
		if err := affected(res.RowsAffected, contracts.ErrRoleNotFound); err != nil {
			return err
		}
		return preserveBreakGlass(tx)
	})
}
