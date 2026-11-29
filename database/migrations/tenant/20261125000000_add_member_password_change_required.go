package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberPasswordChangeRequired marks tenant accounts holding a temporary
// password that someone else set (PWD-01). The member_users manifest in
// CreateMemberAccessTables lists the column.
func AddMemberPasswordChangeRequired() corecontracts.TenantMigration {
	return corecontracts.TenantMigration{Signature: "20261125000000_add_member_password_change_required", Up: func(_ context.Context, s schema.Schema) error {
		has, err := coredatabase.ColumnExists(s, "member_users", "password_change_required")
		if err != nil || has {
			return err
		}
		return s.Table("member_users", func(t schema.Blueprint) {
			t.Boolean("password_change_required").Default(false)
		})
	}}
}
