package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	corecontracts "github.com/gorazana/core/contracts"
)

// CreateMemberAccountSessions adds the tenant's per-person session index.
func CreateMemberAccountSessions() corecontracts.TenantMigration {
	tables := []corecontracts.TenantTableDefinition{
		{Name: "member_account_sessions", Columns: []string{"tenant_id", "id", "user_id", "device", "address", "created_at", "last_seen_at", "ended_at", "ended_reason"}, PrimaryKey: []string{"tenant_id", "id"}},
	}
	return corecontracts.TenantMigration{Signature: "20261121000100_create_member_account_sessions", Tables: tables, Up: func(_ context.Context, s schema.Schema) error {
		if s.HasTable("member_account_sessions") {
			return nil
		}
		return s.Create("member_account_sessions", func(t schema.Blueprint) {
			t.UnsignedBigInteger("tenant_id")
			t.String("id", 32)
			t.Primary("tenant_id", "id")
			t.UnsignedBigInteger("user_id")
			t.String("device", 100)
			t.String("address", 64)
			t.BigInteger("created_at")
			t.BigInteger("last_seen_at")
			t.BigInteger("ended_at").Nullable()
			t.String("ended_reason", 20).Nullable()
			t.Index("tenant_id", "user_id", "created_at")
			t.Foreign("tenant_id", "user_id").References("tenant_id", "id").On("member_users").CascadeOnDelete()
		})
	}}
}
