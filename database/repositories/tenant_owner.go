package repositories

import (
	"context"
	coresecurity "github.com/gorazana/core/contracts/security"
	"time"

	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

// ProvisionTenantOwner atomically creates the owner and their explicit
// tenant grants. It refuses while an account holds the owner role, so it
// never replaces an existing owner's password.
func ProvisionTenantOwner(ctx context.Context, definitions []coresecurity.Permission, user *domain.User) (uint, error) {
	defer grantsChanged(ctx)
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return 0, err
	}
	return provisionTenantOwner(db, definitions, user)
}

func provisionTenantOwner(db coredatabase.TenantDB, definitions []coresecurity.Permission, user *domain.User) (uint, error) {
	if err := ensureMemberCatalogue(db, definitions); err != nil {
		return 0, err
	}
	_, _, permissions, _ := memberRepositories(db)
	all, err := permissions.all(db)
	if err != nil {
		return 0, err
	}
	uid, err := tenantID()
	if err != nil {
		return 0, err
	}
	rid, err := tenantID()
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	err = db.Transaction(func(tx coredatabase.TenantDB) error {
		// An owner role that no account holds any more (removed from its
		// holder, or the holder deleted) is reused: the new account becomes
		// the owner, matching how TenantOwner finds one (R3-REVIEW).
		var roles []entities.MemberRole
		if err := tx.Model(&entities.MemberRole{}).Where("name = ?", "owner").Order("id asc").Limit(1).Find(&roles); err != nil {
			return err
		}
		if len(roles) > 0 {
			holders, err := tx.Model(&entities.MemberRoleUser{}).Where("role_id = ?", roles[0].ID).Count()
			if err != nil {
				return err
			}
			if holders > 0 {
				return corecontracts.ErrTenantOwnerExists
			}
			rid = roles[0].ID
		}
		status := domain.StatusActive
		if user.Status == domain.StatusInvited {
			status = domain.StatusInvited
		}
		owner := mappers.MemberUserToEntity(tx.TenantID, domain.User{Name: user.Name, Email: user.Email, PasswordHash: user.PasswordHash, Status: status, PasswordChangeRequired: user.PasswordChangeRequired}, now)
		owner.ID = uid
		if err := tx.Create(&owner); err != nil {
			return err
		}
		if len(roles) == 0 {
			role := mappers.MemberRoleToEntity(tx.TenantID, domain.Role{Name: "owner", DisplayName: "Tenant owner", Description: "Explicit administration permissions for this tenant"}, now)
			role.ID = rid
			if err := tx.Create(&role); err != nil {
				return err
			}
		}
		ids := make([]uint, 0, len(all))
		wanted := map[string]bool{}
		for _, d := range definitions {
			wanted[d.Name] = true
		}
		for _, p := range all {
			if wanted[p.Name] {
				ids = append(ids, p.ID)
			}
		}
		if err := replacePermissions(tx, rid, ids); err != nil {
			return err
		}
		return replaceAccess(tx, uid, contracts.UserAccess{RoleIDs: []uint{rid}})
	})
	if err != nil {
		return 0, err
	}
	user.ID, user.CreatedAt, user.UpdatedAt = uid, now, now
	return uid, nil
}

// TenantOwner returns the tenant's provisioned owner: the earliest account
// holding the owner role, without grants. ErrTenantOwnerMissing when none.
func TenantOwner(ctx context.Context) (*domain.User, error) {
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return nil, err
	}
	return tenantOwner(db)
}

func tenantOwner(db coredatabase.TenantDB) (*domain.User, error) {
	var rows []entities.MemberUser
	if err := db.Model(&entities.MemberUser{}).
		Where("EXISTS (SELECT 1 FROM member_role_user ru JOIN member_roles r ON r.tenant_id = ru.tenant_id AND r.id = ru.role_id WHERE ru.tenant_id = member_users.tenant_id AND ru.user_id = member_users.id AND r.name = ?)", "owner").
		Order("created_at asc").Order("id asc").Limit(1).Find(&rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, corecontracts.ErrTenantOwnerMissing
	}
	user := mappers.MemberUserToDomain(rows[0])
	return &user, nil
}

// ResetTenantOwnerPassword stores a temporary password hash for the owner,
// marks it for replacement and ends every session the owner holds (the
// credential stamp derives from the hash). It returns the owner.
func ResetTenantOwnerPassword(ctx context.Context, hash string) (*domain.User, error) {
	defer grantsChanged(ctx)
	db, err := facades.TenantDB(ctx)
	if err != nil {
		return nil, err
	}
	return resetTenantOwnerPassword(db, hash)
}

func resetTenantOwnerPassword(db coredatabase.TenantDB, hash string) (*domain.User, error) {
	var owner *domain.User
	err := db.Transaction(func(tx coredatabase.TenantDB) error {
		found, err := tenantOwner(tx)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		changes := map[string]any{"password": hash, "password_changed_at": now, "updated_at": now, "password_change_required": true}
		// Choosing the temporary-password fallback completes an invitation;
		// resetting an inactive owner never reactivates that account.
		if found.Status == domain.StatusInvited {
			changes["status"] = domain.StatusActive
		}
		res, err := tx.Model(&entities.MemberUser{}).Where("id = ?", found.ID).Update(changes)
		if err != nil {
			return err
		}
		if err := affected(res.RowsAffected, contracts.ErrUserNotFound); err != nil {
			return err
		}
		found.PasswordChangeRequired = true
		owner = found
		return endMemberSessions(tx, []uint{found.ID}, contracts.EndedPasswordChanged)
	})
	return owner, err
}
