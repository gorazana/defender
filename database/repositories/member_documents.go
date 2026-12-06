package repositories

import (
	"context"
	"errors"
	"strings"
	"time"

	coredatabase "github.com/gorazana/core/database"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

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
