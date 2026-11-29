package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"
	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberUserStatus adds account status and the last successful sign-in to
// tenant accounts. The member_users manifest in CreateMemberAccessTables lists
// both columns, because each tenant table is declared exactly once.
func AddMemberUserStatus() corecontracts.TenantMigration {
	return corecontracts.TenantMigration{Signature: "20261111000000_add_member_user_status", Up: func(_ context.Context, s schema.Schema) error {
		hasStatus, err := coredatabase.ColumnExists(s, "member_users", "status")
		if err != nil {
			return err
		}
		hasSignIn, err := coredatabase.ColumnExists(s, "member_users", "last_sign_in_at")
		if err != nil {
			return err
		}
		missingStatus, missingSignIn := !hasStatus, !hasSignIn
		if !missingStatus && !missingSignIn {
			return nil
		}
		return s.Table("member_users", func(t schema.Blueprint) {
			if missingStatus {
				t.String("status", 20).Default("active")
			}
			if missingSignIn {
				t.TimestampTz("last_sign_in_at").Nullable()
			}
		})
	}}
}
