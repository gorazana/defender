package seeders

import (
	"errors"
	"strings"

	"github.com/goravel/framework/contracts/database/orm"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
)

type UserSeeder struct{}

func (*UserSeeder) Signature() string { return "AccessUserSeeder" }

// Run executes the seeder logic.
func (*UserSeeder) Run() error {
	config := facades.Config()
	email := strings.ToLower(strings.TrimSpace(config.EnvString("AUTH_SEED_EMAIL")))
	plainPassword := config.EnvString("AUTH_SEED_PASSWORD")
	if email == "" || strings.TrimSpace(plainPassword) == "" {
		// No configured account is optional; a partially configured account is invalid.
		if email == "" && strings.TrimSpace(plainPassword) == "" {
			return nil
		}
		return errors.New("AUTH_SEED_EMAIL and AUTH_SEED_PASSWORD must both be configured")
	}
	password, err := facades.Hash().Make(plainPassword)
	if err != nil {
		return err
	}

	users := []entities.User{
		{Name: config.EnvString("AUTH_SEED_NAME", "Administrator"), Email: email, Password: password},
	}

	var roles []entities.Role
	if err := facades.Orm().Query().Where("name IN ?", []string{"administrator", "member"}).Get(&roles); err != nil {
		return err
	}
	if len(roles) < 2 {
		// Run the prerequisite without marking it as called: the module's later
		// CallOnce must still apply grants after its permission seeder runs.
		if err := (&RoleSeeder{}).Run(); err != nil {
			return err
		}
		if err := facades.Orm().Query().Where("name IN ?", []string{"administrator", "member"}).Get(&roles); err != nil {
			return err
		}
	}

	return facades.Orm().Transaction(func(tx orm.Query) error {
		for i := range users {
			if err := tx.FirstOrCreate(&users[i], entities.User{Email: users[i].Email}); err != nil {
				return err
			}
			for j := range roles {
				if roles[j].Name == "administrator" && roles[j].ID != 0 {
					if err := tx.Model(&users[i]).Association("Roles").Append(&roles[j]); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}
