package seeders

import (
	"github.com/goravel/framework/contracts/database/orm"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
)

type RoleSeeder struct{}

func (*RoleSeeder) Signature() string { return "AccessRoleSeeder" }

// Run executes the seeder logic.
func (*RoleSeeder) Run() error {
	// modules:apply has materialized the installation catalogues. Grant only rows present.
	// Only generic roles. Products seed their own.
	roles := []entities.Role{
		{Name: "administrator", DisplayName: "Administrator", Description: "Application administrator with explicit registered grants"},
		{Name: "member", DisplayName: "Member", Description: "General account without administrative grants"},
	}
	return facades.Orm().Transaction(func(tx orm.Query) error {
		for i := range roles {
			displayName := roles[i].DisplayName
			if err := tx.FirstOrCreate(&roles[i], entities.Role{Name: roles[i].Name}); err != nil {
				return err
			}
			// Fill titles for pre-existing roles, preserving titles customized by a tenant.
			if roles[i].DisplayName == "" {
				if _, err := tx.Model(&roles[i]).Update("display_name", displayName); err != nil {
					return err
				}
			}
		}
		var permissions []entities.Permission
		if err := tx.Get(&permissions); err != nil {
			return err
		}
		if len(roles) > 0 && roles[0].ID != 0 && len(permissions) > 0 {
			return tx.Model(&roles[0]).Association("Permissions").Append(&permissions)
		}
		return nil
	})
}
