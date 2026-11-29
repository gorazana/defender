package tenant

import (
	"context"
	"github.com/goravel/framework/contracts/database/schema"
	core "github.com/gorazana/core/contracts"
)

func CreateMemberExternalIdentities() core.TenantMigration {
	return core.TenantMigration{
		Signature: "20261122000000_create_member_external_identities",
		Tables: []core.TenantTableDefinition{
			{Name: "member_external_identities", Columns: []string{"tenant_id", "provider_id", "subject", "provider_label", "user_id", "created_at"}, PrimaryKey: []string{"tenant_id", "provider_id", "subject"}},
			{Name: "member_sso_policy", Columns: []string{"tenant_id", "required", "break_glass_user_id", "revision"}, PrimaryKey: []string{"tenant_id"}},
		}, Up: func(_ context.Context, s schema.Schema) error {
			if !s.HasTable("member_external_identities") {
				if e := s.Create("member_external_identities", func(t schema.Blueprint) {
					t.UnsignedBigInteger("tenant_id")
					t.String("provider_id", 64)
					t.String("subject", 255)
					t.String("provider_label", 200)
					t.Primary("tenant_id", "provider_id", "subject")
					t.UnsignedBigInteger("user_id")
					t.String("created_at", 40)
					t.Foreign("tenant_id", "user_id").References("tenant_id", "id").On("member_users").CascadeOnDelete()
				}); e != nil {
					return e
				}
			}
			if !s.HasTable("member_sso_policy") {
				return s.Create("member_sso_policy", func(t schema.Blueprint) {
					t.UnsignedBigInteger("tenant_id")
					t.Primary("tenant_id")
					t.Boolean("required").Default(false)
					t.UnsignedBigInteger("break_glass_user_id").Default(0)
					t.UnsignedBigInteger("revision").Default(0)
				})
			}
			return nil
		}}
}
