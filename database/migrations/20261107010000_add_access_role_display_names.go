package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
)

type AddRoleDisplayNames struct{}

func (*AddRoleDisplayNames) Signature() string { return "20261107010000_add_access_role_display_names" }

func (*AddRoleDisplayNames) Up() error {
	exists, err := coredatabase.ColumnExists(facades.Schema(), "roles", "display_name")
	if err != nil || exists {
		return err
	}
	return facades.Schema().Table("roles", func(table schema.Blueprint) {
		table.String("display_name", 100).Default("")
	})
}

func (*AddRoleDisplayNames) Down() error {
	return facades.Schema().Table("roles", func(table schema.Blueprint) {
		table.DropColumn("display_name")
	})
}
