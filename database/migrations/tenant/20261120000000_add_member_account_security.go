package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberAccountSecurity adds email verification and password change times
// to tenant accounts (listed in the member_users manifest) and the tenant's
// single-use account tokens.
func AddMemberAccountSecurity() corecontracts.TenantMigration {
	tables := []corecontracts.TenantTableDefinition{
		{Name: "member_account_tokens", Columns: []string{"tenant_id", "id", "user_id", "purpose", "email", "token_hash", "expires_at", "used_at", "created_at"}, PrimaryKey: []string{"tenant_id", "id"}},
	}
	return corecontracts.TenantMigration{Signature: "20261120000000_add_member_account_security", Tables: tables, Up: func(_ context.Context, s schema.Schema) error {
		hasVerified, err := coredatabase.ColumnExists(s, "member_users", "email_verified_at")
		if err != nil {
			return err
		}
		hasChanged, err := coredatabase.ColumnExists(s, "member_users", "password_changed_at")
		if err != nil {
			return err
		}
		if !hasVerified || !hasChanged {
			if err := s.Table("member_users", func(t schema.Blueprint) {
				if !hasVerified {
					t.TimestampTz("email_verified_at").Nullable()
				}
				if !hasChanged {
					t.TimestampTz("password_changed_at").Nullable()
				}
			}); err != nil {
				return err
			}
		}
		if s.HasTable("member_account_tokens") {
			return nil
		}
		return s.Create("member_account_tokens", func(t schema.Blueprint) {
			t.UnsignedBigInteger("tenant_id")
			t.String("id", 32)
			t.Primary("tenant_id", "id")
			t.UnsignedBigInteger("user_id")
			t.String("purpose", 20)
			t.String("email", 254)
			t.String("token_hash", 64)
			t.BigInteger("expires_at")
			t.BigInteger("used_at").Nullable()
			t.BigInteger("created_at")
			t.Unique("tenant_id", "token_hash")
			t.Index("tenant_id", "user_id", "purpose", "created_at")
			t.Foreign("tenant_id", "user_id").References("tenant_id", "id").On("member_users").CascadeOnDelete()
		})
	}}
}
