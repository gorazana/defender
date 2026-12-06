package repositories

import (
	"context"
	"errors"
	"strings"
	"time"

	orm "github.com/goravel/framework/contracts/database/orm"
	db "github.com/gorazana/core/database"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

type ExternalIdentities struct{}

func (ExternalIdentities) Resolve(ctx context.Context, id contracts.VerifiedExternalIdentity, p contracts.ExternalProviderPolicy, first bool) (contracts.ExternalSignIn, error) {
	defer grantsChanged(ctx)
	ctx = persistenceContext(ctx)
	var result contracts.ExternalSignIn
	if scope.From(ctx).Tenant != 0 {
		t, e := facades.TenantDB(ctx)
		if e != nil {
			return result, e
		}
		e = t.Transaction(func(tx db.TenantDB) error {
			var rows []entities.MemberExternalIdentity
			if e := tx.Model(&entities.MemberExternalIdentity{}).Where("provider_id = ? AND subject = ?", p.ProviderID, id.Subject).Find(&rows); e != nil {
				return e
			}
			users, roles, _, _ := memberRepositories(tx)
			if len(rows) > 0 {
				u, e := users.FindByID(ctx, rows[0].UserID)
				if e != nil {
					return e
				}
				if !u.Active() {
					return contracts.ErrExternalIdentity
				}
				result.UserID = u.ID
				return nil
			}
			if !first {
				return contracts.ErrExternalIdentity
			}
			u, e := users.FindByEmail(ctx, strings.ToLower(strings.TrimSpace(id.Email)))
			if errors.Is(e, contracts.ErrUserNotFound) && p.CreateAccounts {
				if _, e = roles.Get(ctx, p.DefaultRoleID); e != nil {
					return e
				}
				n, e := tenantID()
				if e != nil {
					return e
				}
				now := time.Now().UTC()
				u = &domain.User{Name: coredomain.CleanName(id.Name), Email: strings.ToLower(strings.TrimSpace(id.Email)), Status: domain.StatusActive, PasswordHash: "!external-only", EmailVerifiedAt: &now}
				u.ID = n
				if u.Name == "" {
					u.Name = u.Email
				}
				if len(u.Name) > 200 {
					return contracts.ErrExternalIdentity
				}
				entity := mappers.MemberUserToEntity(tx.TenantID, *u, now)
				if e = tx.Create(&entity); e != nil {
					return e
				}
				if e = replaceAccess(tx, n, contracts.UserAccess{RoleIDs: []uint{p.DefaultRoleID}}); e != nil {
					return e
				}
				result.Created = true
			} else if e != nil {
				return e
			}
			if !u.Active() {
				return contracts.ErrExternalIdentity
			}
			// Email links an account to a provider once; afterwards only the
			// stable subject does (a recycled address must not add a subject).
			if !result.Created {
				n, e := tx.Model(&entities.MemberExternalIdentity{}).Where("provider_id = ? AND user_id = ?", p.ProviderID, u.ID).Count()
				if e != nil {
					return e
				}
				if n > 0 {
					return contracts.ErrExternalIdentity
				}
			}
			row := entities.MemberExternalIdentity{TenantColumn: db.TenantColumn{TenantID: tx.TenantID}, ProviderID: p.ProviderID, ProviderLabel: p.ProviderLabel, Subject: id.Subject, UserID: u.ID, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
			if e = tx.Create(&row); e != nil {
				return e
			}
			result.UserID = u.ID
			result.Linked = true
			return nil
		})
		return result, e
	}
	if p.CreateAccounts || p.DefaultRoleID != 0 {
		return result, contracts.ErrExternalIdentity
	}
	e := facades.Orm().WithContext(ctx).Transaction(func(tx orm.Query) error {
		var rows []entities.ExternalIdentity
		if e := tx.Where("provider_id = ? AND subject = ?", p.ProviderID, id.Subject).Find(&rows); e != nil {
			return e
		}
		var users []entities.User
		if len(rows) > 0 {
			if e := tx.Where("id = ?", rows[0].UserID).Find(&users); e != nil {
				return e
			}
		} else {
			if !first {
				return contracts.ErrExternalIdentity
			}
			if e := tx.Where("email = ?", strings.ToLower(strings.TrimSpace(id.Email))).Find(&users); e != nil {
				return e
			}
		}
		if len(users) != 1 || !mappers.UserToDomain(&users[0]).Active() {
			return contracts.ErrExternalIdentity
		}
		result.UserID = users[0].ID
		if len(rows) > 0 {
			return nil
		}
		// See the tenant realm: email links an account to a provider only once.
		n, e := tx.Model(&entities.ExternalIdentity{}).Where("provider_id = ? AND user_id = ?", p.ProviderID, result.UserID).Count()
		if e != nil {
			return e
		}
		if n > 0 {
			return contracts.ErrExternalIdentity
		}
		row := entities.ExternalIdentity{ProviderID: p.ProviderID, ProviderLabel: p.ProviderLabel, Subject: id.Subject, UserID: result.UserID, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
		if e := tx.Create(&row); e != nil {
			return e
		}
		result.Linked = true
		return nil
	})
	return result, e
}
func (ExternalIdentities) Links(ctx context.Context, user uint) ([]contracts.ExternalLink, error) {
	ctx = persistenceContext(ctx)
	out := []contracts.ExternalLink{}
	if scope.From(ctx).Tenant != 0 {
		t, e := facades.TenantDB(ctx)
		if e != nil {
			return nil, e
		}
		var rows []entities.MemberExternalIdentity
		if e = t.Model(&entities.MemberExternalIdentity{}).Where("user_id = ?", user).Order("provider_id, subject").Find(&rows); e != nil {
			return nil, e
		}
		for _, r := range rows {
			out = append(out, mappers.MemberExternalLink(r))
		}
		return out, nil
	}
	var rows []entities.ExternalIdentity
	if e := facades.Orm().WithContext(ctx).Query().Where("user_id = ?", user).Order("provider_id, subject").Find(&rows); e != nil {
		return nil, e
	}
	for _, r := range rows {
		out = append(out, mappers.ExternalLink(r))
	}
	return out, nil
}
func (ExternalIdentities) Policy(ctx context.Context) (contracts.SSOPolicy, error) {
	ctx = persistenceContext(ctx)
	if scope.From(ctx).Tenant == 0 {
		return contracts.SSOPolicy{}, nil
	}
	t, e := facades.TenantDB(ctx)
	if e != nil {
		return contracts.SSOPolicy{}, e
	}
	return externalPolicy(t)
}
func externalPolicy(t db.TenantDB) (contracts.SSOPolicy, error) {
	var rows []entities.MemberSSOPolicy
	if e := t.Model(&entities.MemberSSOPolicy{}).Find(&rows); e != nil {
		return contracts.SSOPolicy{}, e
	}
	if len(rows) == 0 {
		return contracts.SSOPolicy{}, nil
	}
	return contracts.SSOPolicy{Required: rows[0].Required, BreakGlassUserID: rows[0].BreakGlassUserID}, nil
}
func (ExternalIdentities) SavePolicy(ctx context.Context, p contracts.SSOPolicy) error {
	ctx = persistenceContext(ctx)
	t, e := facades.TenantDB(ctx)
	if e != nil {
		return e
	}
	return t.Transaction(func(tx db.TenantDB) error {
		if err := lockSSOPolicy(tx); err != nil {
			return err
		}
		if p.Required {
			if e := validBreakGlass(tx, p.BreakGlassUserID); e != nil {
				return e
			}
		}
		var rows []entities.MemberSSOPolicy
		if e := tx.Model(&entities.MemberSSOPolicy{}).Find(&rows); e != nil {
			return e
		}
		if len(rows) == 0 {
			return contracts.ErrExternalIdentity // lockSSOPolicy must have materialized the row
		}
		res, e := tx.Model(&entities.MemberSSOPolicy{}).Where("revision = ?", rows[0].Revision).Update(map[string]any{"required": p.Required, "break_glass_user_id": p.BreakGlassUserID, "revision": rows[0].Revision + 1})
		if e != nil {
			return e
		}
		return affected(res.RowsAffected, contracts.ErrExternalIdentity)
	})
}
func (r ExternalIdentities) PasswordAllowed(ctx context.Context, user uint) error {
	p, e := r.Policy(ctx)
	if e != nil {
		return e
	}
	if p.Required && p.BreakGlassUserID != user {
		return contracts.ErrSSORequired
	}
	return nil
}
func (ExternalIdentities) Unlink(ctx context.Context, user uint, provider, subject string, protect bool) error {
	ctx = persistenceContext(ctx)
	if scope.From(ctx).Tenant != 0 {
		t, e := facades.TenantDB(ctx)
		if e != nil {
			return e
		}
		return t.Transaction(func(tx db.TenantDB) error {
			if err := lockSSOPolicy(tx); err != nil {
				return err
			}
			// Acquire an account write lock before counting, serializing two unlink requests.
			res, e := tx.Model(&entities.MemberUser{}).Where("id = ?", user).Update("id", user)
			if e != nil {
				return e
			}
			if res.RowsAffected != 1 {
				return contracts.ErrExternalIdentity
			}
			p, e := externalPolicy(tx)
			if e != nil {
				return e
			}
			if protect || (p.Required && p.BreakGlassUserID != user) {
				n, e := tx.Model(&entities.MemberExternalIdentity{}).Where("user_id = ?", user).Count()
				if e != nil {
					return e
				}
				if n <= 1 {
					return contracts.ErrSSORequired
				}
			}
			res, e = tx.Model(&entities.MemberExternalIdentity{}).Where("user_id = ? AND provider_id = ? AND subject = ?", user, provider, subject).Delete()
			if e != nil {
				return e
			}
			return affected(res.RowsAffected, contracts.ErrExternalIdentity)
		})
	}
	res, e := facades.Orm().WithContext(ctx).Query().Model(&entities.ExternalIdentity{}).Where("user_id = ? AND provider_id = ? AND subject = ?", user, provider, subject).Delete()
	if e != nil {
		return e
	}
	return affected(res.RowsAffected, contracts.ErrExternalIdentity)
}
func (ExternalIdentities) Erase(ctx context.Context, user uint) error {
	defer grantsChanged(ctx)
	ctx = persistenceContext(ctx)
	if scope.From(ctx).Tenant != 0 {
		t, e := facades.TenantDB(ctx)
		if e != nil {
			return e
		}
		_, e = t.Model(&entities.MemberExternalIdentity{}).Where("user_id = ?", user).Delete()
		return e
	}
	_, e := facades.Orm().WithContext(ctx).Query().Model(&entities.ExternalIdentity{}).Where("user_id = ?", user).Delete()
	return e
}

// A required policy's recovery administrator cannot be removed, deactivated,
// or stripped of the explicit SSO-management grant through Access administration.
func preserveBreakGlass(tx db.TenantDB) error {
	p, e := externalPolicy(tx)
	if e != nil {
		return e
	}
	if !p.Required {
		return nil
	}
	return validBreakGlass(tx, p.BreakGlassUserID)
}
func validBreakGlass(tx db.TenantDB, id uint) error {
	if id == 0 {
		return contracts.ErrSSORequired
	}
	users, _, _, checker := memberRepositories(tx)
	user, e := users.FindByID(tx.Context(), id)
	if errors.Is(e, contracts.ErrUserNotFound) {
		return contracts.ErrSSORequired
	}
	if e != nil {
		return e
	}
	if !user.Active() || !user.HasLocalCredential() {
		return contracts.ErrSSORequired
	}
	allowed, e := checker.Allows(tx.Context(), id, "sso.providers.manage")
	if e != nil {
		return e
	}
	if !allowed {
		return contracts.ErrSSORequired
	}
	return nil
}

// Materialize the stable tenant lock row before entering either critical
// section. ON CONFLICT never overwrites an existing policy; concurrent first
// inserts wait for each other on PostgreSQL (and SQLite serializes writes).
// ORM lacks an insert-ignore operation, so this scoped statement uses ORM Exec.
// The harmless row update locks existing rows too, including on SQLite.
func lockSSOPolicy(tx db.TenantDB) error {
	if tx.TenantID == 0 {
		return contracts.ErrExternalIdentity
	}
	if _, e := tx.Exec("INSERT INTO "+tx.Name("member_sso_policy")+" (tenant_id, required, break_glass_user_id, revision) VALUES (?, ?, ?, ?) ON CONFLICT (tenant_id) DO NOTHING", tx.TenantID, false, 0, 0); e != nil {
		return e
	}
	_, e := tx.Model(&entities.MemberSSOPolicy{}).Update("tenant_id", tx.TenantID)
	return e
}
