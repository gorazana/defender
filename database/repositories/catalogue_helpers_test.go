package repositories

import (
	coresecurity "github.com/gorazana/core/contracts/security"
	coredatabase "github.com/gorazana/core/database"
)

// ensureMemberCatalogue syncs test definitions into a tenant's catalogue,
// each under its owning module, as Catalogue.Sync does.
func ensureMemberCatalogue(db coredatabase.TenantDB, definitions []coresecurity.Permission) error {
	byOwner := map[string][]coresecurity.Permission{}
	var owners []string
	for _, d := range definitions {
		owner := permissionOwner(d.Name)
		if _, seen := byOwner[owner]; !seen {
			owners = append(owners, owner)
		}
		byOwner[owner] = append(byOwner[owner], d)
	}
	for _, owner := range owners {
		if _, err := syncTenant(db, owner, byOwner[owner]); err != nil {
			return err
		}
	}
	return nil
}
