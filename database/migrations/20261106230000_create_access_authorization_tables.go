package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"
	"github.com/gorazana/core/facades"
)

type CreateAuthorizationTables struct{}

func (*CreateAuthorizationTables) Signature() string {
	return "20261106230000_create_access_authorization_tables"
}
func (*CreateAuthorizationTables) Up() error {
	s := facades.Schema()
	// Each table is guarded so an interrupted run resumes (MAINT-006).
	if !s.HasTable("roles") {
		if err := s.Create("roles", func(t schema.Blueprint) {
			t.ID()
			t.String("name", 100)
			t.String("description", 255)
			t.Unique("name")
			t.TimestampsTz()
		}); err != nil {
			return err
		}
	}
	if !s.HasTable("permissions") {
		if err := s.Create("permissions", func(t schema.Blueprint) {
			t.ID()
			t.String("name", 100)
			t.String("module", 100)
			t.String("description", 255)
			t.Unique("name")
			t.Index("module")
			t.TimestampsTz()
		}); err != nil {
			return err
		}
	}
	for _, pivot := range []struct{ name, left, leftTable, right, rightTable string }{
		{"role_user", "role_id", "roles", "user_id", "users"},
		{"permission_role", "permission_id", "permissions", "role_id", "roles"},
		{"permission_user", "permission_id", "permissions", "user_id", "users"},
	} {
		if s.HasTable(pivot.name) {
			continue
		}
		if err := s.Create(pivot.name, func(t schema.Blueprint) {
			t.UnsignedBigInteger(pivot.left)
			t.UnsignedBigInteger(pivot.right)
			t.Primary(pivot.left, pivot.right)
			t.Foreign(pivot.left).References("id").On(pivot.leftTable).CascadeOnDelete()
			t.Foreign(pivot.right).References("id").On(pivot.rightTable).CascadeOnDelete()
		}); err != nil {
			return err
		}
	}
	return nil
}
func (*CreateAuthorizationTables) Down() error {
	for _, table := range []string{"permission_user", "permission_role", "role_user", "permissions", "roles"} {
		if err := facades.Schema().DropIfExists(table); err != nil {
			return err
		}
	}
	return nil
}
