package seeders

import (
	"errors"

	"github.com/goravel/framework/contracts/database/orm"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
)

type RoleSeeder struct{}

func (*RoleSeeder) Signature() string { return "AccessRoleSeeder" }

// Run executes the seeder logic.
func (*RoleSeeder) Run() error {
	// Resolve the module-registered catalogue rather than duplicating permission definitions.
	permissionSeeder, ok := facades.Seeder().GetSeeder("AccessPermissionSeeder").(*PermissionSeeder)
	if !ok {
		return errors.New("AccessPermissionSeeder must be registered before role seeding")
	}
	var permissions []entities.Permission
	if err := facades.Orm().Query().Get(&permissions); err != nil {
		return err
	}
	stored := make(map[string]string, len(permissions))
	for _, permission := range permissions {
		stored[permission.Name] = permission.Module
	}
	for _, definition := range permissionSeeder.Definitions {
		if stored[definition.Name] != permissionSeeder.Owner {
			// Direct Run leaves the module's later CallOnce dependency ordering intact.
			if err := permissionSeeder.Run(); err != nil {
				return err
			}
			break
		}
	}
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
