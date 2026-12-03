package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberUserStatus adds account status and the last successful sign-in to
// tenant accounts.
func AddMemberUserStatus() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261111000000_add_member_user_status", Up: func(_ context.Context, s schema.Schema) error {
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
