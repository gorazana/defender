package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"

	"github.com/gorazana/core/facades"
)

// AddAccountSecurity adds email verification and password change times and
// the single-use account token table (password reset, verification).
type AddAccountSecurity struct{}

func (*AddAccountSecurity) Signature() string { return "20261120000000_add_access_account_security" }

func (*AddAccountSecurity) Up() error {
	s := facades.Schema()
	missingVerified := !s.HasColumn("users", "email_verified_at")
	missingChanged := !s.HasColumn("users", "password_changed_at")
	if missingVerified || missingChanged {
		if err := s.Table("users", func(table schema.Blueprint) {
			if missingVerified {
				table.TimestampTz("email_verified_at").Nullable()
			}
			if missingChanged {
				table.TimestampTz("password_changed_at").Nullable()
			}
		}); err != nil {
			return err
		}
	}
	if s.HasTable("account_tokens") {
		return nil
	}
	return s.Create("account_tokens", func(table schema.Blueprint) {
		table.String("id", 32)
		table.Primary("id")
		table.UnsignedBigInteger("user_id")
		table.String("purpose", 20)
		table.String("email", 255)
		table.String("token_hash", 64)
		table.BigInteger("expires_at")
		table.BigInteger("used_at").Nullable()
		table.BigInteger("created_at")
		table.Unique("token_hash").Name("account_tokens_hash_unique")
		table.Index("user_id", "purpose", "created_at").Name("account_tokens_user_index")
	})
}

func (*AddAccountSecurity) Down() error {
	if err := facades.Schema().DropIfExists("account_tokens"); err != nil {
		return err
	}
	return facades.Schema().Table("users", func(table schema.Blueprint) {
		table.DropColumn("email_verified_at", "password_changed_at")
	})
}
