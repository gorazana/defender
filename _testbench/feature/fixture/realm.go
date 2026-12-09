package fixture

import (
	"context"
	"fmt"
	"testing"

	"github.com/goravel/framework/contracts/foundation"

	coretenancy "github.com/gorazana/core/contracts/tenancy"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
)

// Realm is the account realm Defender's first-account command seeds the
// administrator in (ADR-23 R63.1): the installation when a module other
// than core provides tenancy.tenants (Defender with Tenancy), otherwise the
// one tenant of core's default tenants (Defender alone), which every host
// reaches.
type Realm struct {
	App    foundation.Application
	Served bool           // the application serves an installation realm
	Tenant scope.TenantID // 0 when Served
}

// AccountRealm reads the realm of app after its providers ran.
func AccountRealm(t *testing.T, app foundation.Application) Realm {
	t.Helper()
	registry, err := module.Of(app)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := registry.ProviderOf(coretenancy.TenantsBinding)
	if !ok {
		t.Fatal("fixture: no tenancy.tenants provider was selected")
	}
	if owner != "core" {
		return Realm{App: app, Served: true}
	}
	tenants, err := facades.Resolve[coretenancy.Tenants](coretenancy.TenantsBinding)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := tenants.Single(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return Realm{App: app, Tenant: id}
}

// Do runs fn in the realm's scope: tenant 0, or the one tenant entered.
func (r Realm) Do(t *testing.T, fn func(ctx context.Context)) {
	t.Helper()
	if r.Served {
		fn(scope.WithTenant(t.Context(), 0))
		return
	}
	tenants, err := facades.Resolve[coretenancy.Tenants](coretenancy.TenantsBinding)
	if err != nil {
		t.Fatal(err)
	}
	ctx, release, err := tenants.Enter(t.Context(), r.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	fn(ctx)
}

// table names an account table of the realm ("users" or "member_users").
func (r Realm) table(name string) string {
	if r.Served {
		return name
	}
	return "member_" + name
}

// Account reads the realm's account with email, with its roles.
func (r Realm) Account(t *testing.T, email string) *domain.User {
	t.Helper()
	var user *domain.User
	r.Do(t, func(ctx context.Context) {
		var err error
		if r.Served {
			user, err = repositories.NewUsers().FindByEmail(ctx, email)
			if err == nil {
				user, err = repositories.NewUsers().Get(ctx, user.ID)
			}
		} else {
			users, _, _, _, e := repositories.NewMemberRepositories(ctx)
			if e != nil {
				t.Fatal(e)
			}
			user, err = users.FindByEmail(ctx, email)
			if err == nil {
				user, err = users.Get(ctx, user.ID)
			}
		}
		if err != nil {
			t.Fatalf("fixture: account %s: %v", email, err)
		}
	})
	return user
}

// Count counts the rows of one of the realm's access tables ("users",
// "roles", "permission_user", ...) matching where.
func (r Realm) Count(t *testing.T, table, where string, args ...any) int64 {
	t.Helper()
	var n int64
	r.Do(t, func(ctx context.Context) {
		var err error
		if r.Served {
			n, err = facades.Orm().WithContext(ctx).Query().Table(table).Where(where, args...).Count()
		} else {
			db, e := coredatabase.Scoped(ctx)
			if e != nil {
				t.Fatal(e)
			}
			n, err = db.Table(r.table(table)).Where(where, args...).Count()
		}
		if err != nil {
			t.Fatal(err)
		}
	})
	return n
}

// IDs reads the ids of the realm's rows of table ("roles" or
// "permissions") named names, in order.
func (r Realm) IDs(t *testing.T, table string, names ...string) []uint {
	t.Helper()
	out := make([]uint, 0, len(names))
	r.Do(t, func(ctx context.Context) {
		for _, name := range names {
			var ids []uint
			var err error
			if r.Served {
				err = facades.Orm().WithContext(ctx).Query().Table(table).Where("name = ?", name).Pluck("id", &ids)
			} else {
				db, e := coredatabase.Scoped(ctx)
				if e != nil {
					t.Fatal(e)
				}
				err = db.Table(r.table(table)).Where("name = ?", name).Pluck("id", &ids)
			}
			if err != nil || len(ids) != 1 {
				t.Fatalf("fixture: %s %q: %v, %v", table, name, ids, err)
			}
			out = append(out, ids[0])
		}
	})
	return out
}

// AdministratorRole is the role the seeded administrator holds and the
// title pages show for it: the installation's administrator role, or the
// tenant's owner role ("{tenantLabel} owner").
func (r Realm) AdministratorRole() (name, title string) {
	if r.Served {
		return "administrator", "Administrator"
	}
	return repositories.OwnerRole, " owner"
}

// Exec runs a fixture statement on one of the realm's access tables; %s in
// statement is replaced by each name in tables, as the realm names them
// ("permission_role" or "member_permission_role"). In a tenant the
// statement must constrain tenant_id itself (Tenant).
func (r Realm) Exec(t *testing.T, statement string, tables []string, args ...any) {
	t.Helper()
	r.Do(t, func(ctx context.Context) {
		names := make([]any, 0, len(tables))
		var err error
		if r.Served {
			for _, table := range tables {
				names = append(names, table)
			}
			_, err = facades.Orm().WithContext(ctx).Query().Exec(fmt.Sprintf(statement, names...), args...)
		} else {
			db, e := coredatabase.Scoped(ctx)
			if e != nil {
				t.Fatal(e)
			}
			for _, table := range tables {
				names = append(names, db.Name(r.table(table)))
			}
			_, err = db.Exec(fmt.Sprintf(statement, names...), args...)
		}
		if err != nil {
			t.Fatal(err)
		}
	})
}

// Users runs fn with the realm's account repository.
func (r Realm) Users(t *testing.T, fn func(ctx context.Context, users RealmUsers)) {
	t.Helper()
	r.Do(t, func(ctx context.Context) {
		if r.Served {
			fn(ctx, repositories.NewUsers())
			return
		}
		users, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			t.Fatal(err)
		}
		fn(ctx, users)
	})
}

// RealmUsers is the part of the realm's account repository the feature
// tests use.
type RealmUsers interface {
	contracts.UserRepository
	contracts.UserDirectory
}
