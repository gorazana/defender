package tenant

import (
	"context"
	"github.com/goravel/framework/contracts/database/schema"
	coredatabase "github.com/gorazana/core/database"
)

// CreateMemberAccessTables creates the tenant identity and grant tables.
func CreateMemberAccessTables() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261110000000_create_member_access_tables", Up: func(_ context.Context, s schema.Schema) error {
		for _, name := range []string{"member_users", "member_roles", "member_permissions"} {
			if s.HasTable(name) {
				continue
			}
			if err := s.Create(name, func(t schema.Blueprint) {
				t.UnsignedBigInteger("tenant_id")
				t.UnsignedBigInteger("id")
				t.Primary("tenant_id", "id")
				t.String("name", 200)
				switch name {
				case "member_users":
					t.String("email", 254)
					t.String("password", 255)
					t.UnsignedBigInteger("created_by").Nullable()
					t.UnsignedBigInteger("updated_by").Nullable()
					t.Unique("tenant_id", "email")
				case "member_roles":
					t.String("display_name", 200)
					t.String("description", 255)
					t.Unique("tenant_id", "name")
				case "member_permissions":
					t.String("module", 100)
					t.String("description", 255)
					t.Unique("tenant_id", "name")
				}
				t.TimestampsTz()
			}); err != nil {
				return err
			}
		}
		for _, p := range []struct{ name, left, lt, right, rt string }{
			{"member_role_user", "role_id", "member_roles", "user_id", "member_users"},
			{"member_permission_role", "permission_id", "member_permissions", "role_id", "member_roles"},
			{"member_permission_user", "permission_id", "member_permissions", "user_id", "member_users"},
		} {
			if s.HasTable(p.name) {
				continue
			}
			if err := s.Create(p.name, func(t schema.Blueprint) {
				t.UnsignedBigInteger("tenant_id")
				t.UnsignedBigInteger(p.left)
				t.UnsignedBigInteger(p.right)
				t.Primary("tenant_id", p.left, p.right)
				t.Foreign("tenant_id", p.left).References("tenant_id", "id").On(p.lt).CascadeOnDelete()
				t.Foreign("tenant_id", p.right).References("tenant_id", "id").On(p.rt).CascadeOnDelete()
			}); err != nil {
				return err
			}
		}
		return nil
	}}
}
