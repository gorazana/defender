package seeders

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/goravel/framework/contracts/database/orm"

	coretenancy "github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/internal/realm"
)

type UserSeeder struct{}

func (*UserSeeder) Signature() string { return "AccessUserSeeder" }

// Run creates the first administrator from AUTH_SEED_EMAIL, AUTH_SEED_NAME
// and AUTH_SEED_PASSWORD (ADR-23 R63.1): an installation operator with the
// administrator role when the application serves an installation realm;
// otherwise (core's default tenants: defender alone) the owner of the one
// tenant. The operator chooses the password; nothing is generated or shown.
// An account already using the address is left unchanged.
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
	name := config.EnvString("AUTH_SEED_NAME", "Administrator")
	served, err := realm.InstallationServed(facades.App())
	if err != nil {
		return err
	}
	if !served {
		return seedTenantOwner(context.Background(), name, email, password)
	}
	if err := seedOperator(name, email, password); err != nil {
		return err
	}
	facades.Log().Info("first account: installation operator " + email)
	return nil
}

// seedTenantOwner creates the owner of the one tenant of an application
// without a tenancy provider (ADR-23 R63.1).
func seedTenantOwner(ctx context.Context, name, email, hash string) error {
	value, err := facades.App().Make(coretenancy.TenantsBinding)
	if err != nil {
		return err
	}
	tenants, ok := value.(coretenancy.Tenants)
	if !ok {
		return errors.New("tenancy.tenants is not bound to a tenancy.Tenants")
	}
	id, _, err := tenants.Single(ctx)
	if err != nil {
		return err
	}
	scoped, release, err := tenants.Enter(ctx, id)
	if err != nil {
		return err
	}
	defer release()
	created, owner, err := repositories.CreateTenantOwner(scoped, &domain.User{Name: name, Email: email, PasswordHash: hash})
	if err != nil {
		return err
	}
	realmName := "organisation #" + strconv.FormatUint(uint64(id), 10)
	switch {
	case created:
		facades.Log().Info("first account: owner of " + realmName + " " + email)
	case owner:
		facades.Log().Info("first account: " + email + " already owns " + realmName + "; unchanged")
	default:
		facades.Log().Warning("first account: " + email + " already exists in " + realmName + " without owner standing; unchanged")
	}
	return nil
}

// seedOperator creates the installation operator with the administrator
// role (FirstOrCreate: an existing account keeps its password).
func seedOperator(name, email, password string) error {
	users := []entities.User{{Name: name, Email: email, Password: password}}

	var roles []entities.Role
	if err := facades.Orm().Query().Where("name IN ?", []string{"administrator", "member"}).Get(&roles); err != nil {
		return err
	}
	if len(roles) < 2 {
		// Run the role prerequisite without marking it as called. The module's
		// later CallOnce may still run the explicitly requested role seeder.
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
