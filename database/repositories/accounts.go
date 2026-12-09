package repositories

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	contractsorm "github.com/goravel/framework/contracts/database/orm"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

// OwnerRole is the machine name of a tenant's owner role. Holding it is
// owner standing: the role holds every permission of the tenant's catalogue,
// and Catalogue.Sync grants it every permission it adds (ADR-23 R43).
const OwnerRole = "owner"

var (
	// ErrEmailTaken: an account of the realm already uses the address.
	ErrEmailTaken = errors.New("an account of this realm already uses this email")
	// ErrGrantOutsideCatalogue: a granted permission is not in the realm's catalogue.
	ErrGrantOutsideCatalogue = errors.New("a granted permission is not in this realm's catalogue")
)

// AccountsByID reads the identity columns of the accounts of the realm in
// scope with these ids (never a credential); unknown ids are omitted.
func AccountsByID(ctx context.Context, ids []uint) ([]domain.User, error) {
	if scope.From(ctx).Tenant == 0 {
		return NewUsers().accountNames(ctx, ids)
	}
	users, _, _, _, err := NewMemberRepositories(ctx)
	if err != nil {
		return nil, err
	}
	return users.accountNames(ctx, ids)
}

// AccountByEmail reads the identity columns of the account of the realm in
// scope with this (lowercased) address; found is false when there is none.
func AccountByEmail(ctx context.Context, email string) (domain.User, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var reader accountEmailReader = NewUsers()
	if scope.From(ctx).Tenant != 0 {
		users, _, _, _, err := NewMemberRepositories(ctx)
		if err != nil {
			return domain.User{}, false, err
		}
		reader = users
	}
	found, err := reader.accountsByEmail(ctx, []string{email})
	if err != nil || len(found) == 0 {
		return domain.User{}, false, err
	}
	return found[0], true, nil
}

// CreateInvited creates user, invited, in the realm in scope, in one
// transaction. It holds exactly the permissions named in grant, directly
// (each must be in the realm's catalogue, else ErrGrantOutsideCatalogue), or,
// with owner (tenant only), the owner role, which is created when missing and
// given every permission of the tenant's catalogue. An address already used
// in the realm is ErrEmailTaken. Nothing is written on any error.
func CreateInvited(ctx context.Context, user *domain.User, grant []string, owner bool) error {
	defer grantsChanged(ctx)
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))
	user.Status = domain.StatusInvited
	grant = slices.Compact(slices.Sorted(slices.Values(grant)))
	if scope.From(ctx).Tenant == 0 {
		if owner {
			return errors.New("owner standing exists only in a tenant")
		}
		return createInvitedInstallation(ctx, user, grant)
	}
	users, _, _, _, err := NewMemberRepositories(ctx)
	if err != nil {
		return err
	}
	return users.createInvited(user, grant, owner)
}

func createInvitedInstallation(ctx context.Context, user *domain.User, grant []string) error {
	return facades.Orm().WithContext(persistenceContext(ctx)).Transaction(func(tx contractsorm.Query) error {
		taken, err := tx.Model(&entities.User{}).Where("email = ?", user.Email).Exists()
		if err != nil {
			return err
		}
		if taken {
			return ErrEmailTaken
		}
		var ids []uint
		if len(grant) > 0 {
			if err := tx.Model(&entities.Permission{}).WhereIn("name", anyStrings(grant)).Pluck("id", &ids); err != nil {
				return err
			}
			if len(ids) != len(grant) {
				return ErrGrantOutsideCatalogue
			}
		}
		entity := mappers.UserToEntity(user)
		if err := tx.Create(entity); err != nil {
			return err
		}
		user.ID, user.CreatedAt, user.UpdatedAt = entity.ID, entity.CreatedAt, entity.UpdatedAt
		for _, id := range ids {
			if err := tx.Create(&entities.PermissionUser{PermissionID: id, UserID: entity.ID}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *MemberUsers) createInvited(user *domain.User, grant []string, owner bool) error {
	now := time.Now().UTC()
	id, err := r.insertID(&entities.MemberUser{}, func(id uint) error {
		return r.transaction(func(tx coredatabase.Tx) error {
			taken, err := tx.Query().Model(&entities.MemberUser{}).Where("email = ?", user.Email).Exists()
			if err != nil {
				return err
			}
			if taken {
				return ErrEmailTaken
			}
			var permissions []uint
			if owner {
				if err := tx.Query().Model(&entities.MemberPermission{}).Pluck("id", &permissions); err != nil {
					return err
				}
			} else if len(grant) > 0 {
				if err := tx.Query().Model(&entities.MemberPermission{}).WhereIn("name", anyStrings(grant)).Pluck("id", &permissions); err != nil {
					return err
				}
				if len(permissions) != len(grant) {
					return ErrGrantOutsideCatalogue
				}
			}
			account := *user
			account.ID = id
			entity := mappers.MemberUserToEntity(tx.Tenant(), account, now)
			if err := tx.Create(&entity); err != nil {
				return err
			}
			if !owner {
				rows := make([]entities.MemberPermissionUser, 0, len(permissions))
				for _, permission := range permissions {
					rows = append(rows, entities.MemberPermissionUser{Owned: coredatabase.Owned{TenantID: tx.Tenant()}, PermissionID: permission, UserID: id})
				}
				return createAll(tx, rows)
			}
			role, found, err := ownerRole(tx)
			if err != nil {
				return err
			}
			if !found {
				if role, err = tenantID(); err != nil {
					return err
				}
				entity := mappers.MemberRoleToEntity(tx.Tenant(), domain.Role{Name: OwnerRole, DisplayName: "Tenant owner", Description: "Every permission of this tenant"}, now)
				entity.ID = role
				if err := tx.Create(&entity); err != nil {
					return err
				}
			}
			if err := grantRole(tx, role, permissions); err != nil {
				return err
			}
			return tx.Create(&entities.MemberRoleUser{Owned: coredatabase.Owned{TenantID: tx.Tenant()}, RoleID: role, UserID: id})
		})
	})
	if err != nil {
		return err
	}
	user.ID, user.CreatedAt, user.UpdatedAt = id, now, now
	return nil
}

// CreateTenantOwner creates user, active, with owner standing in the tenant
// in scope, in one transaction in the tenant's member tables (ADR-23 R63.1):
// the same owner-role membership an accepted owner invitation gives. An
// account already using the address changes nothing: created is false and
// owner reports whether it holds owner standing.
func CreateTenantOwner(ctx context.Context, user *domain.User) (created, owner bool, err error) {
	if scope.From(ctx).Tenant == 0 {
		return false, false, errors.New("owner standing exists only in a tenant")
	}
	users, _, _, _, err := NewMemberRepositories(ctx)
	if err != nil {
		return false, false, err
	}
	defer grantsChanged(ctx)
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))
	user.Status = domain.StatusActive
	switch err := users.createInvited(user, nil, true); {
	case errors.Is(err, ErrEmailTaken):
		existing, found, err := AccountByEmail(ctx, user.Email)
		if err != nil || !found {
			return false, false, err
		}
		owners, err := OwnerStanding(ctx, []uint{existing.ID})
		return false, owners[existing.ID], err
	case err != nil:
		return false, false, err
	}
	return true, true, nil
}
