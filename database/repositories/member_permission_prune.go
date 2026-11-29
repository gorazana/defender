package repositories

import (
	"context"

	coreauthz "github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
)

// prunableModule reports whether a module's tenant catalogue may be removed.
// Access and Tenancy are the kernel: their permissions exist in every tenant.
func prunableModule(module string) bool {
	return coreauthz.ValidPermissionName(module+".x.y", module) && module != "access" && module != "tenancy"
}

// PrunableMemberPermissions counts the permission rows one module owns in the
// tenant in ctx and the role and user grants that name them.
func PrunableMemberPermissions(ctx context.Context, module string) (corecontracts.PermissionPrune, error) {
	if !prunableModule(module) {
		return corecontracts.PermissionPrune{}, corecontracts.ErrPermissionOutsideCatalogue
	}
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return corecontracts.PermissionPrune{}, err
	}
	return pruneMemberPermissions(db, module, false)
}

// PruneMemberPermissions deletes the permission rows one module owns in the
// tenant in ctx and every grant that names them, in one transaction. Every
// statement is constrained to that tenant by the entity scope, so another
// organisation in a shared store keeps its rows, and ownership is the row's
// module column, so another module's permissions are never touched.
func PruneMemberPermissions(ctx context.Context, module string) (corecontracts.PermissionPrune, error) {
	defer grantsChanged(ctx)
	if !prunableModule(module) {
		return corecontracts.PermissionPrune{}, corecontracts.ErrPermissionOutsideCatalogue
	}
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return corecontracts.PermissionPrune{}, err
	}
	var pruned corecontracts.PermissionPrune
	err = db.Transaction(func(tx coredatabase.TenantDB) error {
		var err error
		pruned, err = pruneMemberPermissions(tx, module, true)
		return err
	})
	if err != nil {
		return corecontracts.PermissionPrune{}, err
	}
	return pruned, nil
}

// pruneMemberPermissions counts (apply false) or deletes. Grants go first so
// no grant ever names a missing permission.
func pruneMemberPermissions(db coredatabase.TenantDB, module string, apply bool) (corecontracts.PermissionPrune, error) {
	var pruned corecontracts.PermissionPrune
	var ids []uint
	if err := db.Model(&entities.MemberPermission{}).Where("module = ?", module).Pluck("id", &ids); err != nil {
		return pruned, err
	}
	pruned.Permissions = int64(len(ids))
	const batch = 500
	for start := 0; start < len(ids); start += batch {
		chunk := ids[start:min(start+batch, len(ids))]
		for _, grant := range []struct {
			entity coredatabase.TenantOwned
			count  *int64
		}{{&entities.MemberPermissionRole{}, &pruned.RoleGrants}, {&entities.MemberPermissionUser{}, &pruned.UserGrants}} {
			if !apply {
				n, err := db.Model(grant.entity).Where("permission_id IN ?", chunk).Count()
				if err != nil {
					return pruned, err
				}
				*grant.count += n
				continue
			}
			result, err := db.Model(grant.entity).Where("permission_id IN ?", chunk).Delete()
			if err != nil {
				return pruned, err
			}
			*grant.count += result.RowsAffected
		}
		if apply {
			if _, err := db.Model(&entities.MemberPermission{}).Where("id IN ?", chunk).Delete(); err != nil {
				return pruned, err
			}
		}
	}
	return pruned, nil
}
