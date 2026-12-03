package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberGrantIndexes indexes tenant grant pivots by (tenant_id, user_id)
// and (tenant_id, role_id); their primary keys lead with the other column.
// The tables are created by CreateMemberAccessTables; indexes add no columns.
func AddMemberGrantIndexes() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261116000000_add_member_grant_indexes", Up: func(_ context.Context, s schema.Schema) error {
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
