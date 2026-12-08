package repositories

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
)

// memberDatabase is one tenant's ORM (core database.Scoped): every query is
// constrained to the tenant in scope and every written row is stamped for it.
type memberDatabase struct {
	db   coredatabase.Tx
	root coredatabase.DB // nil when db is one transaction already
}

// transaction runs fn in a transaction on the store, or in the transaction
// db already is.
func (s *memberDatabase) transaction(fn func(tx coredatabase.Tx) error) error {
	if s.root == nil {
		return fn(s.db)
	}
	return s.root.Transaction(fn)
}

// NewMemberRepositories creates request-scoped adapters on the tenant in ctx.
// The caller retains the resolver operation lock until the final repository
// operation completes.
func NewMemberRepositories(ctx context.Context) (*MemberUsers, *MemberRoles, *MemberPermissions, *MemberAuthorization, error) {
	db, err := coredatabase.Scoped(persistenceContext(ctx))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	users, roles, permissions, checker := memberRepositories(db)
	return users, roles, permissions, checker, nil
}

func memberRepositories(db coredatabase.DB) (*MemberUsers, *MemberRoles, *MemberPermissions, *MemberAuthorization) {
	return repositoriesOn(&memberDatabase{db: db, root: db})
}

// memberRepositoriesIn creates the adapters on one open transaction.
func memberRepositoriesIn(tx coredatabase.Tx) (*MemberUsers, *MemberRoles, *MemberPermissions, *MemberAuthorization) {
	return repositoriesOn(&memberDatabase{db: tx})
}

func repositoriesOn(s *memberDatabase) (*MemberUsers, *MemberRoles, *MemberPermissions, *MemberAuthorization) {
	return &MemberUsers{s}, &MemberRoles{s}, &MemberPermissions{s}, &MemberAuthorization{s}
}

// createAll inserts tenant rows (Create checks each is stamped for the
// tenant in scope); nothing is written for no rows.
func createAll[T ownedRow](t coredatabase.Tx, rows []T) error {
	if len(rows) == 0 {
		return nil
	}
	return t.Create(&rows)
}

func tenantID() (uint, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return uint(binary.BigEndian.Uint64(b[:])&((1<<62)-1)) + 1, nil
}

// affected maps "no row changed" to missing.
func affected(rows int64, missing error) error {
	if rows == 0 {
		return missing
	}
	return nil
}

func memberUnique(ids []uint) []uint {
	out := make([]uint, 0, len(ids))
	seen := map[uint]bool{}
	for _, id := range ids {
		if !seen[id] {
			out = append(out, id)
			seen[id] = true
		}
	}
	return out
}

// exists reports whether the tenant holds the row of model with id.
func exists(t coredatabase.Tx, model ownedRow, id uint) (bool, error) {
	n, err := t.Query().Model(model).Where("id = ?", id).Count()
	return n == 1, err
}

// insertID retries a cryptographic ID collision using a fresh transaction; a
// plain INSERT can never replace an existing account or role on collision.
func (s *memberDatabase) insertID(model ownedRow, insert func(uint) error) (uint, error) {
	for attempt := 0; attempt < 5; attempt++ {
		id, err := tenantID()
		if err != nil {
			return 0, err
		}
		if err = insert(id); err == nil {
			return id, nil
		}
		if found, lookup := exists(s.db, model, id); lookup != nil || !found {
			return 0, err
		}
	}
	return 0, errors.New("could not allocate a unique tenant identity")
}

// on reopens the tenant's store with one call's context (MAINT-008): a
// shorter deadline or an earlier cancellation applies, while the tenant
// stays the one the repositories were created for. A context without a
// tenant is refused by database.Scoped; one of another tenant is refused
// here (access.store.scope_changed) instead of switching tenant.
func (s *memberDatabase) on(ctx context.Context) (*memberDatabase, error) {
	ctx = persistenceContext(ctx)
	if tenant := scope.From(ctx).Tenant; tenant != 0 && tenant != s.db.Tenant() {
		return nil, ErrScopeChanged
	}
	if s.root == nil {
		// Inside a transaction the transaction's context governs.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return s, nil
	}
	db, err := coredatabase.Scoped(ctx)
	if err != nil {
		return nil, err
	}
	return &memberDatabase{db: db, root: db}, nil
}

// ErrScopeChanged refuses a per-call context of another tenant than the one
// the repositories were opened for.
var ErrScopeChanged = errs.New(errs.Forbidden, "access.store.scope_changed", "core.errors.forbidden")

func (r *MemberUsers) at(ctx context.Context) (*MemberUsers, error) {
	s, err := r.on(ctx)
	if err != nil {
		return nil, err
	}
	return &MemberUsers{s}, nil
}

func (r *MemberRoles) at(ctx context.Context) (*MemberRoles, error) {
	s, err := r.on(ctx)
	if err != nil {
		return nil, err
	}
	return &MemberRoles{s}, nil
}

func (p *MemberPermissions) at(ctx context.Context) (*MemberPermissions, error) {
	s, err := p.on(ctx)
	if err != nil {
		return nil, err
	}
	return &MemberPermissions{s}, nil
}

func (a *MemberAuthorization) at(ctx context.Context) (*MemberAuthorization, error) {
	s, err := a.on(ctx)
	if err != nil {
		return nil, err
	}
	return &MemberAuthorization{s}, nil
}

// ownedRow is a scoped entity: it embeds core database.Owned.
type ownedRow interface{ OwnerTenant() scope.TenantID }
