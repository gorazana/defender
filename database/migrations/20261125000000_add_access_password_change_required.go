package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"

	"github.com/gorazana/core/facades"
)

// AddPasswordChangeRequired marks accounts holding a temporary password that
// someone else set (PWD-01). Existing accounts keep their own passwords.
type AddPasswordChangeRequired struct{}

func (*AddPasswordChangeRequired) Signature() string {
	return "20261125000000_add_access_password_change_required"
}

func (*AddPasswordChangeRequired) Up() error {
	s := facades.Schema()
	if s.HasColumn("users", "password_change_required") {
		return nil
	}
	return s.Table("users", func(table schema.Blueprint) {
		table.Boolean("password_change_required").Default(false)
	})
}

func (*AddPasswordChangeRequired) Down() error {
	return facades.Schema().Table("users", func(table schema.Blueprint) {
		table.DropColumn("password_change_required")
	})
}
