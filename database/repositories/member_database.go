package repositories

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/requestcontext"
)

// memberDatabase is one tenant's ORM (core TenantDB): every query is
// constrained to the tenant in scope and every written row is stamped for it.
type memberDatabase struct {
	db coredatabase.TenantDB
}

// NewMemberRepositories creates request-scoped adapters on the tenant in ctx.
// The caller retains the resolver operation lock until the final repository
// operation completes.
func NewMemberRepositories(ctx context.Context) (*MemberUsers, *MemberRoles, *MemberPermissions, *MemberAuthorization, error) {
	db, err := facades.TenantDB(persistenceContext(ctx))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	users, roles, permissions, checker := memberRepositories(db)
	return users, roles, permissions, checker, nil
}

func memberRepositories(db coredatabase.TenantDB) (*MemberUsers, *MemberRoles, *MemberPermissions, *MemberAuthorization) {
	s := &memberDatabase{db: db}
	return &MemberUsers{s}, &MemberRoles{s}, &MemberPermissions{s}, &MemberAuthorization{s}
}

// createAll inserts tenant rows (Create checks each is stamped for the
// tenant in scope); nothing is written for no rows.
func createAll[T coredatabase.TenantOwned](t coredatabase.TenantDB, rows []T) error {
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
func exists(t coredatabase.TenantDB, model coredatabase.TenantOwned, id uint) (bool, error) {
	n, err := t.Model(model).Where("id = ?", id).Count()
	return n == 1, err
}

// insertID retries a cryptographic ID collision using a fresh transaction; a
// plain INSERT can never replace an existing account or role on collision.
func (s *memberDatabase) insertID(model coredatabase.TenantOwned, insert func(uint) error) (uint, error) {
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

// on rebinds the request's handle to one call's context (MAINT-008): a
// shorter deadline or an earlier cancellation applies, while the tenant
// stays the one the repositories were created for (a context with another
// or no tenant scope is refused).
func (s *memberDatabase) on(ctx context.Context) (*memberDatabase, error) {
	db, err := s.db.WithContext(requestcontext.Detach(persistenceContext(ctx)))
	if err != nil {
		return nil, err
	}
	return &memberDatabase{db: db}, nil
}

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
