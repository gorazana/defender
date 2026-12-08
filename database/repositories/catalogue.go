package repositories

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	contractsorm "github.com/goravel/framework/contracts/database/orm"

	coresecurity "github.com/gorazana/core/contracts/security"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	coremodule "github.com/gorazana/core/module"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
)

// Catalogue is Defender's security.catalogue (ADR-23 R42): the permission
// rows of the realm in scope, in the installation tables (permissions,
// permission_role, permission_user) for tenant 0 and in the tenant's member
// tables otherwise. It holds the SQL that left core's authz in step 14.
type Catalogue struct {
	// Declared lists the permission names a module installed in the
	// application declares now (security.Declarations); nil reads the
	// application's module registry. Prune never removes them (ADR-23 R63.2).
	Declared func(ctx context.Context) (map[string]bool, error)
}

var _ coresecurity.Catalogue = Catalogue{}

// permission names are <module>.<resource>.<action>; the module is its first
// segment (the core.permissions.invalid_name rule, ADR-23 R41).
var (
	permissionName = regexp.MustCompile(`^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`)
	moduleName     = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// ValidPermissionName reports a name owned by module.
func ValidPermissionName(name, module string) bool {
	if len(name) > 100 || len(module) > 100 || !permissionName.MatchString(name) || !moduleName.MatchString(module) {
		return false
	}
	return permissionOwner(name) == module
}

func validModule(module string) bool { return len(module) <= 100 && moduleName.MatchString(module) }

// validDeclarations rejects the whole list before anything is written.
func validDeclarations(module string, declared []coresecurity.Permission) error {
	seen := make(map[string]bool, len(declared))
	for _, d := range declared {
		if !ValidPermissionName(d.Name, module) || len(d.Label) > 255 || strings.TrimSpace(d.Label) == "" || seen[d.Name] {
			return errs.New(errs.Invalid, "access.catalogue.invalid_permission", "access.access_invalid").
				With(errs.Field{Path: "permission", Code: "access.catalogue.invalid_permission", Message: d.Name})
		}
		seen[d.Name] = true
	}
	return nil
}

// inRealm refuses a declared permission whose Available excludes the realm
// in scope (ADR-23 R59.8.3): TenantOnly in the installation, InstallationOnly
// in a tenant. core authz.SyncCatalogues already filters by realm, so this is
// defence in depth and never fires in a correct application.
func inRealm(tenant scope.TenantID, declared []coresecurity.Permission) error {
	for _, d := range declared {
		if (tenant == 0 && d.Available == coresecurity.TenantOnly) || (tenant != 0 && d.Available == coresecurity.InstallationOnly) {
			return errs.New(errs.Invalid, "access.catalogue.outside_realm", "access.access_invalid").
				With(errs.Field{Path: "available", Code: "access.catalogue.outside_realm", Message: d.Name})
		}
	}
	return nil
}

func ownedElsewhere(name, owner string) error {
	return errs.New(errs.Conflict, "access.catalogue.owned_elsewhere", "access.access_conflict").
		With(errs.Field{Path: "permission", Code: "access.catalogue.owned_elsewhere", Message: name + " (" + owner + ")"})
}

// Sync adds or relabels module's declared permissions in the catalogue of
// the realm in scope, in one transaction, and returns how many it added. A
// name owned by another module is errs.Conflict and an invalid declaration
// errs.Invalid; in both cases nothing is written. It never removes a
// permission or a grant. In a tenant, every permission it adds is granted to
// the tenant's owner role (owner standing, ADR-23 R43).
func (Catalogue) Sync(ctx context.Context, module string, declared []coresecurity.Permission) (int, error) {
	defer grantsChanged(ctx)
	if !validModule(module) {
		return 0, errs.New(errs.Invalid, "access.catalogue.invalid_module", "access.access_invalid")
	}
	if err := validDeclarations(module, declared); err != nil {
		return 0, err
	}
	if err := inRealm(scope.From(ctx).Tenant, declared); err != nil {
		return 0, err
	}
	if len(declared) == 0 {
		return 0, nil
	}
	if scope.From(ctx).Tenant == 0 {
		return syncInstallation(ctx, module, declared)
	}
	db, err := coredatabase.Scoped(persistenceContext(ctx))
	if err != nil {
		return 0, err
	}
	return syncTenant(db, module, declared)
}

func syncInstallation(ctx context.Context, module string, declared []coresecurity.Permission) (int, error) {
	added := 0
	err := facades.Orm().WithContext(persistenceContext(ctx)).Transaction(func(tx contractsorm.Query) error {
		added = 0
		for _, d := range declared {
			var existing []entities.Permission
			if err := tx.Model(&entities.Permission{}).Where("name = ?", d.Name).Limit(1).Find(&existing); err != nil {
				return err
			}
			if len(existing) > 0 {
				if existing[0].Module != module {
					return ownedElsewhere(d.Name, existing[0].Module)
				}
				if existing[0].Description == d.Label {
					continue
				}
				if _, err := tx.Model(&entities.Permission{}).Where("id = ?", existing[0].ID).Update(map[string]any{"description": d.Label, "updated_at": time.Now().UTC()}); err != nil {
					return err
				}
				continue
			}
			if err := tx.Create(&entities.Permission{Name: d.Name, Module: module, Description: d.Label}); err != nil {
				return err
			}
			added++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return added, nil
}

func syncTenant(db coredatabase.DB, module string, declared []coresecurity.Permission) (int, error) {
	added := 0
	err := db.Transaction(func(tx coredatabase.Tx) error {
		added = 0
		now := time.Now().UTC()
		var ids []uint
		for _, d := range declared {
			var current []entities.MemberPermission
			if err := tx.Query().Model(&entities.MemberPermission{}).Where("name = ?", d.Name).Limit(1).Find(&current); err != nil {
				return err
			}
			switch {
			case len(current) == 0:
				id, err := tenantID()
				if err != nil {
					return err
				}
				entity := mappers.MemberPermissionToEntity(tx.Tenant(), id, module, d, now)
				if err := tx.Create(&entity); err != nil {
					return err
				}
				ids = append(ids, id)
				added++
			case current[0].Module != module:
				return ownedElsewhere(d.Name, current[0].Module)
			case current[0].Description != d.Label:
				if _, err := tx.Query().Model(&entities.MemberPermission{}).Where("id = ?", current[0].ID).Update(map[string]any{"description": d.Label, "updated_at": now}); err != nil {
					return err
				}
			}
		}
		if len(ids) == 0 {
			return nil
		}
		owner, found, err := ownerRole(tx)
		if err != nil || !found {
			return err
		}
		return grantRole(tx, owner, ids)
	})
	if err != nil {
		return 0, err
	}
	return added, nil
}

// ownerRole is the tenant's owner role ("owner"), when it exists.
func ownerRole(tx coredatabase.Tx) (uint, bool, error) {
	var roles []entities.MemberRole
	if err := tx.Query().Model(&entities.MemberRole{}).Where("name = ?", OwnerRole).Order("id asc").Limit(1).Find(&roles); err != nil {
		return 0, false, err
	}
	if len(roles) == 0 {
		return 0, false, nil
	}
	return roles[0].ID, true, nil
}

// grantRole adds permissions to a tenant role; existing grants are kept
// (native upsert: the builder has none).
func grantRole(tx coredatabase.Tx, role uint, permissions []uint) error {
	for _, id := range permissions {
		if _, err := tx.Exec("INSERT INTO "+tx.Name("member_permission_role")+" (tenant_id,role_id,permission_id) VALUES (?,?,?) ON CONFLICT DO NOTHING", tx.Tenant(), role, id); err != nil {
			return err
		}
	}
	return nil
}

// Prune removes module's permissions not named in keep (keep == nil: all of
// them) from the catalogue of the realm in scope, with every role and direct
// grant that names them, in one transaction. apply == false only counts.
// Ownership is the row's module column, so another module's permissions are
// never touched; grants go first, in batches of 500, so no grant ever names a
// missing permission.
//
// A name it would remove that a module installed in the application declares
// now is errs.Conflict access.catalogue.declared, naming the first such name
// in name order; nothing is written, and apply == false answers the same
// (ADR-23 R63.2). The protection is by declaration, not by a list of owners:
// a module may still prune a name it no longer declares.
func (c Catalogue) Prune(ctx context.Context, module string, keep []string, apply bool) (coresecurity.Pruned, error) {
	defer grantsChanged(ctx)
	if !validModule(module) {
		return coresecurity.Pruned{}, errs.New(errs.Invalid, "access.catalogue.invalid_module", "access.access_invalid")
	}
	declared, err := c.declared(ctx)
	if err != nil {
		return coresecurity.Pruned{}, err
	}
	if scope.From(ctx).Tenant == 0 {
		orm := facades.Orm().WithContext(persistenceContext(ctx))
		if !apply {
			return pruneInstallation(orm.Query(), module, keep, declared, false)
		}
		var pruned coresecurity.Pruned
		err := orm.Transaction(func(tx contractsorm.Query) error {
			var err error
			pruned, err = pruneInstallation(tx, module, keep, declared, true)
			return err
		})
		if err != nil {
			return coresecurity.Pruned{}, err
		}
		return pruned, nil
	}
	db, err := coredatabase.Scoped(persistenceContext(ctx))
	if err != nil {
		return coresecurity.Pruned{}, err
	}
	if !apply {
		return pruneTenant(db, module, keep, declared, false)
	}
	var pruned coresecurity.Pruned
	err = db.Transaction(func(tx coredatabase.Tx) error {
		var err error
		pruned, err = pruneTenant(tx, module, keep, declared, true)
		return err
	})
	if err != nil {
		return coresecurity.Pruned{}, err
	}
	return pruned, nil
}

// pruneBatch bounds the permission ids of one grant statement.
const pruneBatch = 500

// declared is the application's declared permission names.
func (c Catalogue) declared(ctx context.Context) (map[string]bool, error) {
	if c.Declared != nil {
		return c.Declared(ctx)
	}
	registry, err := coremodule.Of(facades.App())
	if err != nil {
		return nil, errs.Wrap(err, errs.Unavailable, "access.catalogue.unavailable")
	}
	out := map[string]bool{}
	for _, permission := range coresecurity.Declarations.All(registry) {
		out[permission.Name] = true
	}
	return out, nil
}

// prunable lists the ids of module's rows whose name is not kept; a name
// that is declared is errs.Conflict access.catalogue.declared (the first in
// name order), before anything is counted or written.
func prunable(rows []entities.Permission, keep []string, declared map[string]bool) ([]uint, error) {
	ids := make([]uint, 0, len(rows))
	var refused []string
	for _, row := range rows {
		if slices.Contains(keep, row.Name) {
			continue
		}
		if declared[row.Name] {
			refused = append(refused, row.Name)
		}
		ids = append(ids, row.ID)
	}
	if len(refused) > 0 {
		slices.Sort(refused)
		return nil, errs.New(errs.Conflict, "access.catalogue.declared", "access.access_conflict").
			With(errs.Field{Path: "permission", Code: "access.catalogue.declared", Message: refused[0]})
	}
	return ids, nil
}

func pruneInstallation(query contractsorm.Query, module string, keep []string, declared map[string]bool, apply bool) (coresecurity.Pruned, error) {
	var pruned coresecurity.Pruned
	var rows []entities.Permission
	if err := query.Model(&entities.Permission{}).Select("id", "name").Where("module = ?", module).Find(&rows); err != nil {
		return pruned, err
	}
	ids, err := prunable(rows, keep, declared)
	if err != nil {
		return pruned, err
	}
	pruned.Permissions = int64(len(ids))
	for start := 0; start < len(ids); start += pruneBatch {
		chunk := ids[start:min(start+pruneBatch, len(ids))]
		for _, table := range []string{"permission_role", "permission_user"} {
			if !apply {
				n, err := query.Table(table).Where("permission_id IN ?", chunk).Count()
				if err != nil {
					return pruned, err
				}
				pruned.Grants += n
				continue
			}
			result, err := query.Table(table).Where("permission_id IN ?", chunk).Delete()
			if err != nil {
				return pruned, err
			}
			pruned.Grants += result.RowsAffected
		}
		if apply {
			if _, err := query.Model(&entities.Permission{}).Where("id IN ?", chunk).Delete(); err != nil {
				return pruned, err
			}
		}
	}
	return pruned, nil
}

func pruneTenant(db coredatabase.Tx, module string, keep []string, declared map[string]bool, apply bool) (coresecurity.Pruned, error) {
	var pruned coresecurity.Pruned
	var members []entities.MemberPermission
	if err := db.Query().Model(&entities.MemberPermission{}).Where("module = ?", module).Find(&members); err != nil {
		return pruned, err
	}
	rows := make([]entities.Permission, 0, len(members))
	for _, member := range members {
		rows = append(rows, entities.Permission{ID: member.ID, Name: member.Name})
	}
	ids, err := prunable(rows, keep, declared)
	if err != nil {
		return pruned, err
	}
	pruned.Permissions = int64(len(ids))
	for start := 0; start < len(ids); start += pruneBatch {
		chunk := ids[start:min(start+pruneBatch, len(ids))]
		for _, grant := range []ownedRow{&entities.MemberPermissionRole{}, &entities.MemberPermissionUser{}} {
			if !apply {
				n, err := db.Query().Model(grant).Where("permission_id IN ?", chunk).Count()
				if err != nil {
					return pruned, err
				}
				pruned.Grants += n
				continue
			}
			result, err := db.Query().Model(grant).Where("permission_id IN ?", chunk).Delete()
			if err != nil {
				return pruned, err
			}
			pruned.Grants += result.RowsAffected
		}
		if apply {
			if _, err := db.Query().Model(&entities.MemberPermission{}).Where("id IN ?", chunk).Delete(); err != nil {
				return pruned, err
			}
		}
	}
	return pruned, nil
}
