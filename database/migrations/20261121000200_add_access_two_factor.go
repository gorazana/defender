package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"

	"github.com/gorazana/core/facades"
)

// AddTwoFactor adds the authenticator secret (encrypted), when two-step
// verification was turned on, and the last accepted code step.
type AddTwoFactor struct{}

func (*AddTwoFactor) Signature() string { return "20261121000200_add_access_two_factor" }

func (*AddTwoFactor) Up() error {
	s := facades.Schema()
	missingSecret, missingEnabled, missingStep := !s.HasColumn("users", "mfa_secret"), !s.HasColumn("users", "mfa_enabled_at"), !s.HasColumn("users", "mfa_last_step")
	if !missingSecret && !missingEnabled && !missingStep {
		return nil
	}
	return s.Table("users", func(table schema.Blueprint) {
		if missingSecret {
			table.Text("mfa_secret").Nullable()
		}
		if missingEnabled {
			table.TimestampTz("mfa_enabled_at").Nullable()
		}
		if missingStep {
			table.BigInteger("mfa_last_step").Default(0)
		}
	})
}

func (*AddTwoFactor) Down() error {
	return facades.Schema().Table("users", func(table schema.Blueprint) {
		table.DropColumn("mfa_secret", "mfa_enabled_at", "mfa_last_step")
	})
}
