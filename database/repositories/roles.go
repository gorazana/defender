package repositories

import (
	"context"
	"time"

	contractsorm "github.com/goravel/framework/contracts/database/orm"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

type Roles struct{}

var _ contracts.RoleRepository = (*Roles)(nil)

func NewRoles() *Roles { return &Roles{} }

func (*Roles) query(ctx context.Context) contractsorm.Query {
	return facades.Orm().WithContext(ctx).Query()
}

type pivotCount struct {
	ID    uint  `gorm:"column:id"`
	Total int64 `gorm:"column:total"`
}

func countBy(ctx context.Context, table, column string) (map[uint]int64, error) {
	var rows []pivotCount
	if err := facades.Orm().WithContext(ctx).Query().Table(table).Select(column+" AS id", "COUNT(*) AS total").Group(column).Scan(&rows); err != nil {
		return nil, err
	}
	counts := make(map[uint]int64, len(rows))
	for _, row := range rows {
		counts[row.ID] = row.Total
	}
	return counts, nil
}

func (r *Roles) List(ctx context.Context) ([]contracts.RoleSummary, error) {
	var records []entities.Role
	if err := r.query(ctx).With("Permissions").Order("display_name asc").Order("name asc").Get(&records); err != nil {
		return nil, err
	}
	members, err := countBy(ctx, "role_user", "role_id")
	if err != nil {
		return nil, err
	}
	roles := mappers.RolesToDomain(records)
	summaries := make([]contracts.RoleSummary, 0, len(roles))
	for _, role := range roles {
		summaries = append(summaries, contracts.RoleSummary{Role: role, Users: members[role.ID]})
	}
	return summaries, nil
}

func (r *Roles) Get(ctx context.Context, id uint) (*domain.Role, error) {
	var records []entities.Role
	if err := r.query(ctx).With("Permissions").Where("id = ?", id).Limit(1).Get(&records); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, contracts.ErrRoleNotFound
	}
	role := mappers.RolesToDomain(records)[0]
	return &role, nil
}

func (r *Roles) Members(ctx context.Context, roleID uint, limit int) ([]domain.User, int64, error) {
	scope := "id IN (SELECT user_id FROM role_user WHERE role_id = ?)"
	total, err := r.query(ctx).Model(&entities.User{}).Where(scope, roleID).Count()
	if err != nil {
		return nil, 0, err
	}
	var records []entities.User
	if err := r.query(ctx).Where(scope, roleID).Order("name asc").Limit(limit).Get(&records); err != nil {
		return nil, 0, err
	}
	users := make([]domain.User, 0, len(records))
	for i := range records {
		users = append(users, *mappers.UserToDomain(&records[i]))
	}
	return users, total, nil
}

func (r *Roles) NameTaken(ctx context.Context, name string) (bool, error) {
	return r.query(ctx).Model(&entities.Role{}).Where("name = ?", name).Exists()
}

func (r *Roles) Create(ctx context.Context, role *domain.Role, permissionIDs []uint) error {
	defer grantsChanged(ctx)
	return facades.Orm().WithContext(ctx).Transaction(func(tx contractsorm.Query) error {
		entity := &entities.Role{Name: role.Name, DisplayName: role.DisplayName, Description: role.Description}
		if err := tx.Create(entity); err != nil {
			return err
		}
		role.ID, role.CreatedAt, role.UpdatedAt = entity.ID, entity.CreatedAt, entity.UpdatedAt
		return replaceRolePermissions(tx, entity.ID, permissionIDs)
	})
}

func (r *Roles) Update(ctx context.Context, role *domain.Role, permissionIDs []uint) error {
	defer grantsChanged(ctx)
	return facades.Orm().WithContext(ctx).Transaction(func(tx contractsorm.Query) error {
		result, err := tx.Model(&entities.Role{}).Where("id = ?", role.ID).Update(map[string]any{
			"display_name": role.DisplayName, "description": role.Description, "updated_at": time.Now(),
		})
		if err != nil {
			return err
		}
		if result.RowsAffected == 0 {
			return contracts.ErrRoleNotFound
		}
		return replaceRolePermissions(tx, role.ID, permissionIDs)
	})
}

func replaceRolePermissions(tx contractsorm.Query, roleID uint, permissionIDs []uint) error {
	if _, err := tx.Where("role_id = ?", roleID).Delete(&entities.PermissionRole{}); err != nil {
		return err
	}
	if len(permissionIDs) == 0 {
		return nil
	}
	rows := make([]entities.PermissionRole, 0, len(permissionIDs))
	for _, id := range permissionIDs {
		rows = append(rows, entities.PermissionRole{PermissionID: id, RoleID: roleID})
	}
	return tx.Create(&rows)
}

func (r *Roles) Delete(ctx context.Context, id uint) error {
	defer grantsChanged(ctx)
	return facades.Orm().WithContext(ctx).Transaction(func(tx contractsorm.Query) error {
		if _, err := tx.Where("role_id = ?", id).Delete(&entities.RoleUser{}); err != nil {
			return err
		}
		if _, err := tx.Where("role_id = ?", id).Delete(&entities.PermissionRole{}); err != nil {
			return err
		}
		result, err := tx.Where("id = ?", id).Delete(&entities.Role{})
		if err != nil {
			return err
		}
		if result.RowsAffected == 0 {
			return contracts.ErrRoleNotFound
		}
		return nil
	})
}

func (r *Roles) FindByIDs(ctx context.Context, ids []uint) ([]domain.Role, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var records []entities.Role
	if err := r.query(ctx).With("Permissions").WhereIn("id", anyIDs(ids)).Get(&records); err != nil {
		return nil, err
	}
	return mappers.RolesToDomain(records), nil
}

func (r *Roles) Count(ctx context.Context) (int64, error) {
	return r.query(ctx).Model(&entities.Role{}).Count()
}

func anyIDs(ids []uint) []any {
	values := make([]any, 0, len(ids))
	for _, id := range ids {
		values = append(values, id)
	}
	return values
}

type Permissions struct{}

var _ contracts.PermissionRepository = (*Permissions)(nil)

func NewPermissions() *Permissions { return &Permissions{} }

func (*Permissions) query(ctx context.Context) contractsorm.Query {
	return facades.Orm().WithContext(ctx).Query()
}

func (p *Permissions) List(ctx context.Context) ([]contracts.PermissionSummary, error) {
	var records []entities.Permission
	if err := p.query(ctx).With("Roles").Order("module asc").Order("name asc").Get(&records); err != nil {
		return nil, err
	}
	direct, err := countBy(ctx, "permission_user", "permission_id")
	if err != nil {
		return nil, err
	}
	summaries := make([]contracts.PermissionSummary, 0, len(records))
	for _, record := range records {
		permission := mappers.PermissionsToDomain([]entities.Permission{record})[0]
		summaries = append(summaries, contracts.PermissionSummary{Permission: permission, Roles: mappers.RolesToDomain(record.Roles), DirectUsers: direct[record.ID]})
	}
	return summaries, nil
}

func (p *Permissions) All(ctx context.Context) ([]domain.Permission, error) {
	var records []entities.Permission
	if err := p.query(ctx).Order("module asc").Order("name asc").Get(&records); err != nil {
		return nil, err
	}
	return mappers.PermissionsToDomain(records), nil
}

func (p *Permissions) FindByIDs(ctx context.Context, ids []uint) ([]domain.Permission, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var records []entities.Permission
	if err := p.query(ctx).WhereIn("id", anyIDs(ids)).Get(&records); err != nil {
		return nil, err
	}
	return mappers.PermissionsToDomain(records), nil
}

func (p *Permissions) Count(ctx context.Context) (int64, error) {
	return p.query(ctx).Model(&entities.Permission{}).Count()
}
