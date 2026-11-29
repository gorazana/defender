package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"

	"github.com/gorazana/core/facades"
)

type CreateUsersTable struct{}

func (m *CreateUsersTable) Signature() string {
	return "20261106210000_create_access_users_table"
}

func (m *CreateUsersTable) Up() error {
	if !facades.Schema().HasTable("users") {
		return facades.Schema().Create("users", func(table schema.Blueprint) {
			table.ID()
			table.String("name", 100)
			table.String("email", 255)
			table.String("password", 255)
			table.Unique("email").Name("users_email_unique")
			table.UnsignedBigInteger("created_by").Nullable()
			table.TimestampsTz()
			table.UnsignedBigInteger("updated_by").Nullable()
		})
	}

	schemaFacade := facades.Schema()
	missingName := !schemaFacade.HasColumn("users", "name")
	missingEmail := !schemaFacade.HasColumn("users", "email")
	missingPassword := !schemaFacade.HasColumn("users", "password")
	missingCreatedBy := !schemaFacade.HasColumn("users", "created_by")
	missingUpdatedBy := !schemaFacade.HasColumn("users", "updated_by")
	if missingName || missingEmail || missingPassword || missingCreatedBy || missingUpdatedBy {
		if err := schemaFacade.Table("users", func(table schema.Blueprint) {
			if missingName {
				table.String("name", 100).Nullable()
			}
			if missingEmail {
				table.String("email", 255).Nullable()
			}
			if missingPassword {
				table.String("password", 255).Nullable()
			}
			if missingCreatedBy {
				table.UnsignedBigInteger("created_by").Nullable()
			}
			if missingUpdatedBy {
				table.UnsignedBigInteger("updated_by").Nullable()
			}
		}); err != nil {
			return err
		}
	}

	if !schemaFacade.HasIndex("users", "users_email_unique") {
		return schemaFacade.Table("users", func(table schema.Blueprint) {
			table.Unique("email").Name("users_email_unique")
		})
	}

	return nil
}

func (m *CreateUsersTable) Down() error {
	return facades.Schema().DropIfExists("users")
}
