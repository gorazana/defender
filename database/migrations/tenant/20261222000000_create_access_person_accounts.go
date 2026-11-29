package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	corecontracts "github.com/gorazana/core/contracts"
)

// CreateAccessPersonAccounts records the accounts created for people
// (MemberAccounts.InviteMember): the request each was created with, so a
// repeat is recognised as the same request.
func CreateAccessPersonAccounts() corecontracts.TenantMigration {
	return corecontracts.TenantMigration{Signature: "20261222000000_create_access_person_accounts",
		Tables: []corecontracts.TenantTableDefinition{{Name: "access_person_accounts",
			Columns:    []string{"tenant_id", "person_id", "user_id", "email", "name", "locale", "role_keys", "created_by", "created_at"},
			PrimaryKey: []string{"tenant_id", "person_id"}}},
		Up: func(_ context.Context, s schema.Schema) error {
			if s.HasTable("access_person_accounts") {
				return nil
			}
			return s.Create("access_person_accounts", func(t schema.Blueprint) {
				t.UnsignedBigInteger("tenant_id")
				t.String("person_id", 64)
				t.UnsignedBigInteger("user_id")
				t.String("email", 254)
				t.String("name", 200)
				t.String("locale", 20)
				t.String("role_keys", 2000)
				t.UnsignedBigInteger("created_by")
				t.TimestampTz("created_at")
				t.Primary("tenant_id", "person_id")
				t.Unique("tenant_id", "user_id")
				t.Foreign("tenant_id", "user_id").References("tenant_id", "id").On("member_users").CascadeOnDelete()
			})
		},
	}
}
