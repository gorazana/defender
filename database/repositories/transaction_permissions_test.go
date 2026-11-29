package repositories

import (
	"context"
	"errors"
	"testing"
	"time"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

func TestTenantPermissionCheckUsesOwnersOnlyConnection(t *testing.T) {
	pool, tenant, other := memberTestDB(t)
	if err := ensureMemberCatalogue(pool.tenant(tenant), permissionSetCatalogue); err != nil {
		t.Fatal(err)
	}
	users, roles, permissions, _, err := pool.open(tenant)
	if err != nil {
		t.Fatal(err)
	}
	all, err := permissions.All(tenant)
	if err != nil || len(all) != len(permissionSetCatalogue) {
		t.Fatalf("permission catalogue = %v, %v", all, err)
	}
	role := &domain.Role{Name: "viewer", DisplayName: "Viewer"}
	if err := roles.Create(tenant, role, []uint{all[0].ID}); err != nil {
		t.Fatal(err)
	}
	account := &domain.User{Name: "Ada", Email: "ada@example.test", PasswordHash: "hash"}
	access := contracts.UserAccess{RoleIDs: []uint{role.ID}, PermissionIDs: []uint{all[1].ID}}
	if err := users.CreateWithAccess(tenant, account, access); err != nil {
		t.Fatal(err)
	}
	// memberTestDB supplies one connection. This transaction already holds it.
	// A separate acquisition would block until the deadline and miss its writes.
	ctx, cancel := context.WithTimeout(tenant, 3*time.Second)
	defer cancel()
	checker := NewAuthorization()
	err = pool.tenant(ctx).Transaction(func(tx coredatabase.TenantDB) error {
		allowed, err := checker.AllowsInTenantTransaction(ctx, tx, account.ID, all[0].Name, all[1].Name)
		if err != nil || !allowed {
			t.Fatalf("active account's two grants = %v, %v", allowed, err)
		}
		allowed, err = checker.AllowsInTenantTransaction(ctx, tx, account.ID, all[0].Name, all[2].Name)
		if err != nil || allowed {
			t.Fatalf("missing required grant = %v, %v", allowed, err)
		}
		allowed, err = checker.AllowsInTenantTransaction(other, tx, account.ID, all[0].Name)
		if !errors.Is(err, coredatabase.ErrScopeChanged) || allowed {
			t.Fatalf("cross-tenant check = %v, %v", allowed, err)
		}
		if _, err := tx.Table("member_users").Where("id = ?", account.ID).Update("status", domain.StatusInactive); err != nil {
			return err
		}
		allowed, err = checker.AllowsInTenantTransaction(ctx, tx, account.ID, all[0].Name)
		if err != nil || allowed {
			t.Fatalf("same-transaction deactivation = %v, %v", allowed, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
