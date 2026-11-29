package repositories

import (
	"context"
	"errors"
	"strings"
	"time"

	coreauthz "github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

// InstallMemberPermissions adds another module's tenant catalogue to the
// tenant in ctx and, when grantOwner is set, grants it to the provisioned
// owner role only. Access and tenancy catalogues keep their own path;
// a permission owned by a different module is never taken over.
func InstallMemberPermissions(ctx context.Context, definitions []corecontracts.PermissionDefinition, grantOwner bool) (int, error) {
	defer grantsChanged(ctx)
	for _, d := range definitions {
		if !coreauthz.ValidPermissionName(d.Name, d.Module) || d.Module == "access" || d.Module == "tenancy" || len(d.Description) > 255 {
			return 0, corecontracts.ErrPermissionOutsideCatalogue
		}
	}
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return 0, err
	}
	return installMemberPermissions(db, definitions, grantOwner)
}

// InstallRegisteredPermissions installs every registered tenant catalogue
// (module.TenantPermissions) in the tenant in ctx, Access's own tenant
// catalogue included, in one transaction. It is idempotent; grantOwner adds
// them to the provisioned owner role only and never removes a grant.
func InstallRegisteredPermissions(ctx context.Context, definitions []corecontracts.PermissionDefinition, grantOwner bool) (int, error) {
	defer grantsChanged(ctx)
	// Tenancy also owns tenant-profile capabilities. Admit only the exact
	// tenant definitions its provider registered, keeping its landlord
	// administration catalogue outside every tenant store.
	trustedTenancy := map[string]bool{}
	for _, definition := range definitions {
		if definition.Module != "tenancy" {
			continue
		}
		registered, err := module.Current().TenantPermissionList()
		if err != nil {
			return 0, err
		}
		for _, allowed := range registered {
			if allowed.Module == "tenancy" {
				trustedTenancy[allowed.Name] = true
			}
		}
		break
	}
	for _, d := range definitions {
		if !registeredPermissionAllowed(d, trustedTenancy) {
			return 0, corecontracts.ErrPermissionOutsideCatalogue
		}
	}
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return 0, err
	}
	return installMemberPermissions(db, definitions, grantOwner)
}

func registeredPermissionAllowed(d corecontracts.PermissionDefinition, trustedTenancy map[string]bool) bool {
	return coreauthz.ValidPermissionName(d.Name, d.Module) && len(d.Description) <= 255 &&
		(d.Module != "access" || accessTenantPermission(d)) &&
		(d.Module != "tenancy" || trustedTenancy[d.Name])
}

func installMemberPermissions(db coredatabase.TenantDB, definitions []corecontracts.PermissionDefinition, grantOwner bool) (int, error) {
	added := 0
	err := db.Transaction(func(tx coredatabase.TenantDB) error {
		added = 0
		now := time.Now().UTC()
		var ids []uint
		for _, d := range definitions {
			var current []entities.MemberPermission
			if err := tx.Model(&entities.MemberPermission{}).Where("name = ?", d.Name).Limit(1).Find(&current); err != nil {
				return err
			}
			switch {
			case len(current) == 0:
				id, err := tenantID()
				if err != nil {
					return err
				}
				entity := mappers.MemberPermissionToEntity(tx.TenantID, id, d, now)
				if err := tx.Create(&entity); err != nil {
					return err
				}
				ids = append(ids, id)
				added++
			case current[0].Module != d.Module:
				return corecontracts.ErrPermissionOutsideCatalogue
			default:
				if _, err := tx.Model(&entities.MemberPermission{}).Where("id = ?", current[0].ID).Update(map[string]any{"description": d.Description, "updated_at": now}); err != nil {
					return err
				}
				ids = append(ids, current[0].ID)
			}
		}
		if !grantOwner {
			return nil
		}
		var owner []entities.MemberRole
		if err := tx.Model(&entities.MemberRole{}).Where("name = ?", "owner").Limit(1).Find(&owner); err != nil {
			return err
		}
		if len(owner) == 0 {
			return nil
		}
		for _, id := range ids {
			// An existing grant is kept (native upsert: the builder has none).
			if _, err := tx.Exec("INSERT INTO "+tx.Name("member_permission_role")+" (tenant_id,role_id,permission_id) VALUES (?,?,?) ON CONFLICT DO NOTHING", tx.TenantID, owner[0].ID, id); err != nil {
				return err
			}
		}
		return nil
	})
	return added, err
}

// ImportedAccount is one accepted row of a tenant account import.
type ImportedAccount struct {
	// ID is zero for a new account.
	ID         uint
	Name       string
	Email      string
	Status     string
	AddRoleIDs []uint
}

// ImportMemberAccounts writes every accepted account in one transaction, or
// none. New accounts receive the given unusable password hash, so an
// administrator must set a password before they can sign in. Roles are
// added; existing roles and direct permissions are never removed.
func ImportMemberAccounts(ctx context.Context, accounts []ImportedAccount, passwordHash string, actor uint) (created, updated int, err error) {
	defer grantsChanged(ctx)
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return 0, 0, err
	}
	return importMemberAccounts(db, accounts, passwordHash, actor)
}

func importMemberAccounts(db coredatabase.TenantDB, accounts []ImportedAccount, passwordHash string, actor uint) (created, updated int, err error) {
	err = db.Transaction(func(tx coredatabase.TenantDB) error {
		created, updated = 0, 0
		now := time.Now().UTC()
		for _, account := range accounts {
			id := account.ID
			if id == 0 {
				// New accounts wait for their owner to accept an invitation.
				var err error
				if id, err = tenantID(); err != nil {
					return err
				}
				by := actor
				entity := mappers.MemberUserToEntity(tx.TenantID, domain.User{Base: coredomain.Base{ID: id, CreatedBy: &by, UpdatedBy: &by},
					Name: account.Name, Email: strings.ToLower(account.Email), PasswordHash: passwordHash, Status: domain.StatusInvited}, now)
				if err := tx.Create(&entity); err != nil {
					return err
				}
				created++
			} else {
				values := map[string]any{"name": account.Name, "updated_at": now, "updated_by": actor}
				if account.Status != "" {
					values["status"] = account.Status
				}
				res, err := tx.Model(&entities.MemberUser{}).Where("id = ?", id).Update(values)
				if err != nil {
					return err
				}
				if err := affected(res.RowsAffected, contracts.ErrUserNotFound); err != nil {
					return err
				}
				updated++
			}
			for _, role := range memberUnique(account.AddRoleIDs) {
				found, err := exists(tx, &entities.MemberRole{}, role)
				if err != nil {
					return err
				}
				if !found {
					return errors.New("tenant role does not exist")
				}
				// Roles are added; an existing assignment is kept (native
				// upsert: the builder has none).
				if _, err := tx.Exec("INSERT INTO "+tx.Name("member_role_user")+" (tenant_id,role_id,user_id) VALUES (?,?,?) ON CONFLICT DO NOTHING", tx.TenantID, role, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return created, updated, nil
}
