package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberTwoFactor adds two-step verification to tenant accounts (listed
// in the member_users manifest).
func AddMemberTwoFactor() corecontracts.TenantMigration {
	return corecontracts.TenantMigration{Signature: "20261121000200_add_member_two_factor", Up: func(_ context.Context, s schema.Schema) error {
		missing := map[string]bool{}
		for _, column := range []string{"mfa_secret", "mfa_enabled_at", "mfa_last_step"} {
			has, err := coredatabase.ColumnExists(s, "member_users", column)
			if err != nil {
				return err
			}
			missing[column] = !has
		}
		if !missing["mfa_secret"] && !missing["mfa_enabled_at"] && !missing["mfa_last_step"] {
			return nil
		}
		return s.Table("member_users", func(t schema.Blueprint) {
			if missing["mfa_secret"] {
				t.Text("mfa_secret").Nullable()
			}
			if missing["mfa_enabled_at"] {
				t.TimestampTz("mfa_enabled_at").Nullable()
			}
			if missing["mfa_last_step"] {
				t.BigInteger("mfa_last_step").Default(0)
			}
		})
	}}
}
