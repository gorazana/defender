package usecases_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	core "github.com/gorazana/core/contracts"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

// jitUsers adds the account lookups External needs to the in-memory directory.
type jitUsers struct{ *directory }

var _ contracts.UserDirectory = jitUsers{}

func (u jitUsers) EmailExists(context.Context, string) (bool, error) { return false, nil }
func (u jitUsers) FindByEmail(context.Context, string) (*domain.User, error) {
	return nil, contracts.ErrUserNotFound
}
func (u jitUsers) FindByID(ctx context.Context, id uint) (*domain.User, error) {
	return u.Get(ctx, id)
}
func (u jitUsers) Create(context.Context, *domain.User) error { return nil }

// grants answers Gate checks from the directory's effective permissions.
type grants struct{ *directory }

func (g grants) Allows(_ context.Context, id uint, ability string) (bool, error) {
	if _, ok := g.users[id]; !ok {
		return false, nil
	}
	for _, p := range g.hydrate(id).EffectivePermissions() {
		if p.Name == ability {
			return true, nil
		}
	}
	return false, nil
}

// SSO-FIX-02: an SSO administrator cannot make a JIT provider grant a role
// with permissions they do not hold, nor configure JIT without account creation.
func TestJITDefaultRoleRequiresGrantAuthority(t *testing.T) {
	d := newDirectory()
	for id, name := range map[uint]string{20: "sso.providers.manage", 21: "access.users.create"} {
		d.permissions[id] = domain.Permission{Base: coredomain.Base{ID: id}, Name: name, Module: "sso", Description: name}
	}
	d.addRole(30, "sso_admin", 20, 21, 1) // may create accounts, holds view only
	d.addRole(31, "sso_only", 20)         // may not create accounts
	d.addRole(32, "owner", 20, 21, 1, 2, 3, 4, 5)
	d.addUser(1, "sso@example.test", []uint{30}, nil)
	d.addUser(2, "narrow@example.test", []uint{31}, nil)
	d.addUser(3, "owner@example.test", []uint{32}, nil)
	ctx := core.WithTenantScope(context.Background(), core.TenantScope{TenantID: 7, Connection: "tenant"})
	service := func(actor uint) *usecases.External {
		return &usecases.External{Users: jitUsers{d}, RolesStore: roleStore{d}, Checker: grants{d}, Session: &sessionPort{userID: actor}}
	}

	if e := service(1).ValidateRole(ctx, 12); e != nil { // viewer: access.users.view, held
		t.Fatalf("held role refused: %v", e)
	}
	for _, role := range []uint{10, 11, 32} { // user_admin, bursar, owner: not held
		if e := service(1).ValidateRole(ctx, role); !errors.Is(e, core.ErrExternalIdentity) {
			t.Fatalf("role %d accepted from a narrower administrator: %v", role, e)
		}
	}
	if e := service(2).ValidateRole(ctx, 12); !errors.Is(e, core.ErrExternalIdentity) {
		t.Fatalf("JIT configured without account creation: %v", e)
	}
	if e := service(3).ValidateRole(ctx, 32); e != nil {
		t.Fatalf("owner refused own role: %v", e)
	}

	roles, e := service(1).Roles(ctx)
	if e != nil {
		t.Fatal(e)
	}
	offered := map[uint]bool{}
	for _, r := range roles {
		offered[r.ID] = true
	}
	if !offered[12] || !offered[30] || offered[10] || offered[11] || offered[32] {
		t.Fatalf("offered roles %v", offered)
	}
	if roles, e = service(2).Roles(ctx); e != nil || len(roles) != 0 {
		t.Fatalf("roles offered without account creation: %v %v", roles, e)
	}
}

func TestExternalRoleChoicesRetainRawIdentityForAdapterLabels(t *testing.T) {
	d := newDirectory()
	for id, name := range map[uint]string{20: "sso.providers.manage", 21: "access.users.create"} {
		d.permissions[id] = domain.Permission{Base: coredomain.Base{ID: id}, Name: name, Module: "sso", Description: name}
	}
	d.addRole(32, "owner", 20, 21, 1, 2, 3, 4, 5)
	d.roles[32].DisplayName = "Tenant owner"
	d.roles[12].DisplayName = "  Custom {tenantLabel}  "
	d.roles[11].DisplayName = ""
	d.addUser(1, "owner@example.test", []uint{32}, nil)
	ctx := core.WithTenantScope(context.Background(), core.TenantScope{TenantID: 7, Connection: "tenant"})
	service := &usecases.External{Users: jitUsers{d}, RolesStore: roleStore{d}, Checker: grants{d}, Session: &sessionPort{userID: 1}}
	roles, err := service.Roles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != len(d.roles) {
		t.Fatalf("offered %d roles; want %d authorized roles", len(roles), len(d.roles))
	}
	for _, role := range roles {
		stored, ok := d.roles[role.ID]
		if !ok {
			t.Fatalf("unknown role ID %d", role.ID)
		}
		if role.Name != stored.Name {
			t.Errorf("role %d machine name = %q; want %q", role.ID, role.Name, stored.Name)
		}
		if !reflect.DeepEqual(role, *stored) {
			t.Errorf("role %d lost raw role metadata before reaching the display adapter", role.ID)
		}
	}
}
