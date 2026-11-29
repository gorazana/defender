package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"
	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberGrantIndexes indexes tenant grant pivots by (tenant_id, user_id)
// and (tenant_id, role_id); their primary keys lead with the other column.
// The tables are declared in CreateMemberAccessTables; indexes add no columns.
func AddMemberGrantIndexes() corecontracts.TenantMigration {
	return corecontracts.TenantMigration{Signature: "20261116000000_add_member_grant_indexes", Up: func(_ context.Context, s schema.Schema) error {
		for _, index := range []struct {
			table   string
			columns []string
		}{
			{"member_role_user", []string{"tenant_id", "user_id"}},
			{"member_permission_user", []string{"tenant_id", "user_id"}},
			{"member_permission_role", []string{"tenant_id", "role_id"}},
		} {
			if err := coredatabase.EnsureIndexes(s, index.table, index.columns); err != nil {
				return err
			}
		}
		return nil
	}}
}
