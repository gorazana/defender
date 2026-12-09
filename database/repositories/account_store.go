package repositories

import (
	"context"
	"errors"
	"time"

	contractsorm "github.com/goravel/framework/contracts/database/orm"
	frameworkdb "github.com/goravel/framework/database/db"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/mappers"
	"github.com/gorazana/defender/domain"
)

// AccountStore keeps account tokens and the session index in the realm of
// the context: the tenant's member_account_* tables through core database.Scoped
// (every statement constrained by tenant_id) or the landlord's account_*
// tables through the ORM facade.
type AccountStore struct{}

var (
	_ contracts.AccountTokens   = AccountStore{}
	_ contracts.AccountSessions = AccountStore{}
)

// accountRealm is one operation's ORM for the realm of the context.
type accountRealm struct {
	scoped   bool
	tenant   coredatabase.Tx
	db       coredatabase.DB // nil inside a transaction
	orm      contractsorm.Orm
	landlord contractsorm.Query
}

func (s AccountStore) realm(ctx context.Context) (accountRealm, error) {
	ctx = persistenceContext(ctx)
	if scope.From(ctx).Tenant != 0 {
		t, err := coredatabase.Scoped(ctx)
		if err != nil {
			return accountRealm{}, err
		}
		return accountRealm{scoped: true, tenant: t, db: t}, nil
	}
	orm := facades.Orm().WithContext(ctx)
	return accountRealm{orm: orm, landlord: orm.Query()}, nil
}

func (r accountRealm) tenantID() scope.TenantID {
	if r.scoped {
		return r.tenant.Tenant()
	}
	return 0
}

func (r accountRealm) tokens() contractsorm.Query {
	if r.scoped {
		return r.tenant.Query().Model(&entities.MemberAccountToken{})
	}
	return r.landlord.Model(&entities.AccountToken{})
}

func (r accountRealm) sessions() contractsorm.Query {
	if r.scoped {
		return r.tenant.Query().Model(&entities.MemberAccountSession{})
	}
	return r.landlord.Model(&entities.AccountSession{})
}

// users addresses the account table by name: these writes touch only the
// columns they name (no automatic updated_at, no unmapped two-step column).
func (r accountRealm) users() contractsorm.Query {
	if r.scoped {
		return r.tenant.Table("member_users")
	}
	return r.landlord.Table("users")
}

func (r accountRealm) create(entity any) error {
	if r.scoped {
		return r.tenant.Create(entity)
	}
	return r.landlord.Create(entity)
}

func (r accountRealm) transaction(fn func(accountRealm) error) error {
	if r.scoped {
		if r.db == nil {
			return fn(r)
		}
		return r.db.Transaction(func(tx coredatabase.Tx) error {
			return fn(accountRealm{scoped: true, tenant: tx})
		})
	}
	return r.orm.Transaction(func(tx contractsorm.Query) error {
		return fn(accountRealm{orm: r.orm, landlord: tx})
	})
}

// Issue is the per-person issue limit (A2). Its transaction starts with a
// no-op UPDATE of the account row: on PostgreSQL that takes the row lock,
// so concurrent issues for the person wait for it; on SQLite a transaction
// that starts by writing takes the database write lock (waiting on the busy
// timeout) instead of failing a later read-to-write upgrade. Under that lock
// it counts the window's tokens and only then withdraws and inserts.
func (s AccountStore) Issue(ctx context.Context, token contracts.AccountToken, since time.Time, limit int) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	issued := false
	err = r.transaction(func(tx accountRealm) error {
		res, err := tx.users().Where("id = ?", token.UserID).Update(map[string]any{"status": frameworkdb.Raw("status")})
		if err != nil {
			return err
		}
		if res.RowsAffected == 0 {
			return contracts.ErrUserNotFound
		}
		if limit > 0 {
			n, err := tx.tokens().Where("user_id = ? AND purpose = ? AND created_at >= ?", token.UserID, token.Purpose, since.UTC().UnixMilli()).Count()
			if err != nil {
				return err
			}
			if n >= int64(limit) {
				return nil
			}
		}
		now := token.CreatedAt.UTC().UnixMilli()
		if _, err := tx.tokens().Where("user_id = ? AND purpose = ? AND used_at IS NULL", token.UserID, token.Purpose).Update("used_at", now); err != nil {
			return err
		}
		// Expired tokens are kept a week (the issue limit counts them), then
		// removed; recovery codes do not expire.
		if _, err := tx.tokens().Where("expires_at < ?", now-7*24*time.Hour.Milliseconds()).Delete(); err != nil {
			return err
		}
		if err := tx.create(mappers.AccountTokenEntity(tx.tenantID(), mappers.AccountTokenToColumns(token))); err != nil {
			return err
		}
		issued = true
		return nil
	})
	return issued, err
}

func (s AccountStore) Find(ctx context.Context, purpose, hash string, now time.Time) (contracts.AccountToken, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return contracts.AccountToken{}, err
	}
	var rows []entities.AccountTokenColumns
	if err := r.tokens().Where("purpose = ? AND token_hash = ? AND used_at IS NULL AND expires_at > ?", purpose, hash, now.UTC().UnixMilli()).Limit(1).Find(&rows); err != nil {
		return contracts.AccountToken{}, err
	}
	if len(rows) == 0 {
		return contracts.AccountToken{}, contracts.ErrTokenInvalid
	}
	return mappers.AccountTokenToDomain(rows[0]), nil
}

func (s AccountStore) Use(ctx context.Context, id string, now time.Time) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	ms := now.UTC().UnixMilli()
	res, err := r.tokens().Where("id = ? AND used_at IS NULL AND expires_at > ?", id, ms).Update("used_at", ms)
	if err != nil {
		return false, err
	}
	return res.RowsAffected == 1, nil
}

func (s AccountStore) MarkEmailVerified(ctx context.Context, userID uint, email string, at time.Time) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	res, err := r.users().Where("id = ? AND email = ?", userID, email).Update("email_verified_at", at.UTC())
	if err != nil {
		return false, err
	}
	return res.RowsAffected == 1, nil
}

// Redeem is one transaction: token used (still unused and unexpired),
// password, status and verification on the account (still at the token's
// address and in the expected status), sessions ended. Any failure rolls
// back, so a failed write never leaves a used token on an account that was
// not changed (before PERF-F13 the token was used first, outside a
// transaction, and an invitation could be lost).
func (s AccountStore) Redeem(ctx context.Context, redemption contracts.Redemption) (bool, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return false, err
	}
	return redeem(r, redemption)
}

// errNotRedeemable rolls a redemption back without an error to the caller.
var errNotRedeemable = errors.New("token not redeemable")

func redeem(r accountRealm, redemption contracts.Redemption) (bool, error) {
	now := redemption.Now.UTC()
	ms := now.UnixMilli()
	redeemed := false
	err := r.transaction(func(tx accountRealm) error {
		if tx.scoped && redemption.Activate {
			// Status changes of tenant accounts serialise on the SSO policy
			// row, as MemberUsers.SetStatus does.
			if err := lockSSOPolicy(tx.tenant); err != nil {
				return err
			}
		}
		purpose := contracts.TokenReset
		if redemption.Activate {
			purpose = contracts.TokenInvite
		}
		used, err := tx.tokens().Where("id = ? AND user_id = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?", redemption.TokenID, redemption.UserID, purpose, ms).Update("used_at", ms)
		if err != nil {
			return err
		}
		if used.RowsAffected != 1 {
			return errNotRedeemable
		}
		values := map[string]any{"password": redemption.PasswordHash, "password_changed_at": now,
			"updated_by": redemption.UserID, "updated_at": now, "email_verified_at": now}
		account := tx.users().Where("id = ? AND email = ?", redemption.UserID, redemption.Email)
		if redemption.Activate {
			values["status"] = domain.StatusActive
			account = account.Where("status = ?", domain.StatusInvited)
		} else {
			account = account.Where("(status = ? OR status = '')", domain.StatusActive)
		}
		changed, err := account.Update(values)
		if err != nil {
			return err
		}
		if changed.RowsAffected != 1 {
			return errNotRedeemable
		}
		// A new password ends every signed-in session in the index.
		if _, err := tx.sessions().Where("user_id = ? AND ended_at IS NULL", redemption.UserID).
			Update(map[string]any{"ended_at": ms, "ended_reason": contracts.EndedPasswordChanged}); err != nil {
			return err
		}
		redeemed = true
		return nil
	})
	if errors.Is(err, errNotRedeemable) {
		return false, nil
	}
	return redeemed, err
}

// Revoke withdraws every unused token of the person for purpose.
func (s AccountStore) Revoke(ctx context.Context, userID uint, purpose string, now time.Time) (int, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return 0, err
	}
	res, err := r.tokens().Where("user_id = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?", userID, purpose, now.UTC().UnixMilli()).Update("used_at", now.UTC().UnixMilli())
	if err != nil {
		return 0, err
	}
	return int(res.RowsAffected), nil
}

// Pending lists the realm's unused, unexpired tokens of purpose, oldest
// first, at most limit.
func (s AccountStore) Pending(ctx context.Context, purpose string, now time.Time, limit int) ([]contracts.AccountToken, error) {
	r, err := s.realm(ctx)
	if err != nil {
		return nil, err
	}
	var rows []entities.AccountTokenColumns
	if err := r.tokens().Where("purpose = ? AND used_at IS NULL AND expires_at > ?", purpose, now.UTC().UnixMilli()).
		Order("created_at asc").Order("id asc").Limit(limit).Find(&rows); err != nil {
		return nil, err
	}
	out := make([]contracts.AccountToken, 0, len(rows))
	for _, row := range rows {
		out = append(out, mappers.AccountTokenToDomain(row))
	}
	return out, nil
}

// OwnerStanding reports which of ids hold the tenant's owner role in the
// realm in scope; installation accounts never do (ADR-23 R43).
func OwnerStanding(ctx context.Context, ids []uint) (map[uint]bool, error) {
	out := map[uint]bool{}
	if scope.From(ctx).Tenant == 0 || len(ids) == 0 {
		return out, nil
	}
	db, err := coredatabase.Scoped(persistenceContext(ctx))
	if err != nil {
		return nil, err
	}
	role, found, err := ownerRole(db)
	if err != nil || !found {
		return out, err
	}
	var owners []uint
	if err := db.Query().Model(&entities.MemberRoleUser{}).Where("role_id = ?", role).WhereIn("user_id", anyIDs(memberUnique(ids))).Pluck("user_id", &owners); err != nil {
		return nil, err
	}
	for _, id := range owners {
		out[id] = true
	}
	return out, nil
}
