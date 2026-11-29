package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"

	"github.com/gorazana/core/facades"
)

// AddUserStatus adds account status and the last successful sign-in. Existing
// accounts become active, so upgrading never locks anyone out.
type AddUserStatus struct{}

func (*AddUserStatus) Signature() string { return "20261111000000_add_access_user_status" }

func (*AddUserStatus) Up() error {
	schemaFacade := facades.Schema()
	missingStatus := !schemaFacade.HasColumn("users", "status")
	missingSignIn := !schemaFacade.HasColumn("users", "last_sign_in_at")
	if !missingStatus && !missingSignIn {
		return nil
	}
	return schemaFacade.Table("users", func(table schema.Blueprint) {
		if missingStatus {
			table.String("status", 20).Default("active")
		}
		if missingSignIn {
			table.TimestampTz("last_sign_in_at").Nullable()
		}
	})
}

func (*AddUserStatus) Down() error {
	return facades.Schema().Table("users", func(table schema.Blueprint) {
		table.DropColumn("status", "last_sign_in_at")
	})
}
