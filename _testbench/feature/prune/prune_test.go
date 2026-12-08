// Package prune covers RS2-3.3: module:purge removes one module's permission
// rows and grants from the landlord and from each organisation, and nothing
// else. Both organisations here share one store.
package prune_test

import (
	"context"
	"errors"
	"fmt"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/contracts/tenancy"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/scope"
	"path/filepath"
	"testing"
	"time"

	accessfixture "app/tests/packages/access/feature/fixture"
	coreauthz "github.com/gorazana/core/authz"
	core "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/defender/database/entities"
)

const password = "Synthetic-prune-access-519!"

var (
	ledger = []coresecurity.Permission{
		{Name: "ledger.entries.view", Label: "View ledger entries"},
		{Name: "ledger.entries.manage", Label: "Manage ledger entries"},
	}
	journal = []coresecurity.Permission{{Name: "journal.pages.view", Label: "View journal pages"}}
)

func TestPrunePermissionsRemovesOneModuleOnly(t *testing.T) {
	cfg := facades.Config()
	dir := t.TempDir()
	for k, v := range map[string]any{"labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(dir, "landlord.sqlite"),
		"session.default": "file", "session.files": filepath.Join(dir, "sessions"), "session.gc_interval": -1, "hashing.bcrypt.rounds": 4,
		"AUTH_SEED_EMAIL": "platform@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Platform",
		"TENANT_SHARED_CONNECTION": "sqlite", "TENANT_LOCK_DIRECTORY": filepath.Join(dir, "locks"), "TENANT_SQLITE_DATABASES": 0,
		"filesystems.disks.local.root": filepath.Join(dir, "disk"), "DOCUMENTATION_BACKGROUND": false} {
		old := cfg.Get(k)
		cfg.Add(k, v)
		t.Cleanup(func() { cfg.Add(k, old) })
	}
	app := accessfixture.Boot(t)
	for _, command := range []string{"migrate", accessfixture.InstallModulesCommand(t, app), "db:seed"} {
		if err := app.MakeArtisan().Call(command); err != nil {
			t.Fatal(command, err)
		}
	}
	ctx := t.Context()
	orm := facades.Orm().WithContext(ctx)

	// Landlord: two modules' permissions, each granted to a role and directly
	// to the operator.
	for _, catalogue := range []struct {
		owner       string
		definitions []coresecurity.Permission
	}{
		{"ledger", ledger}, {"journal", journal},
	} {
		if err := coreauthz.SeedPermissions(catalogue.owner, catalogue.definitions); err != nil {
			t.Fatal(err)
		}
	}
	var operator entities.User
	if err := orm.Query().Where("email = ?", "platform@example.test").FirstOrFail(&operator); err != nil {
		t.Fatal(err)
	}
	role := entities.Role{Name: "bookkeeper", DisplayName: "Bookkeeper"}
	if err := orm.Query().Create(&role); err != nil {
		t.Fatal(err)
	}
	for _, definition := range append(append([]coresecurity.Permission{}, ledger...), journal...) {
		var permission entities.Permission
		if err := orm.Query().Where("name = ?", definition.Name).FirstOrFail(&permission); err != nil {
			t.Fatal(err)
		}
		if err := orm.Query().Create(&entities.PermissionRole{PermissionID: permission.ID, RoleID: role.ID}); err != nil {
			t.Fatal(err)
		}
		if err := orm.Query().Create(&entities.PermissionUser{PermissionID: permission.ID, UserID: operator.ID}); err != nil {
			t.Fatal(err)
		}
	}
	landlordBefore := landlordCounts(t)

	// Two organisations in the shared store, each with both modules installed
	// and granted to its owner role and directly to its owner.
	browser := featuretest.New(t, app.MakeRoute(), "localhost")
	browser.Login("platform@example.test", password)
	operations, err := facades.Resolve[tenancy.Tenants](tenancy.TenantsBinding)
	if err != nil {
		t.Fatal(err)
	}
	owners, err := facades.Resolve[core.TenantAccounts](core.TenantAccountsBinding)
	if err != nil {
		t.Fatal(err)
	}
	installer, err := facades.Resolve[core.TenantPermissionInstaller](core.TenantPermissionsBinding)
	if err != nil {
		t.Fatal(err)
	}
	enter := func(tenant uint) (context.Context, func()) {
		scoped, release, err := operations.Enter(ctx, scope.TenantID(tenant))
		if err != nil {
			t.Fatal(err)
		}
		return scoped, release
	}
	run := time.Now().UnixNano() % 1000000000
	var tenants []uint
	for _, slug := range []string{fmt.Sprintf("prune-one-%d", run), fmt.Sprintf("prune-two-%d", run)} {
		tenant := featuretest.ID(browser.JSON("POST", "/api/admin/tenants", map[string]any{"name": slug, "slug": slug}, 201)["tenant"])
		if err := app.MakeArtisan().Call(fmt.Sprintf("tenant:migrate --tenant=%d", tenant)); err != nil {
			t.Fatal(err)
		}
		scoped, release := enter(tenant)
		owner, _, err := owners.ProvisionOwner(scoped, core.TenantOwnerInput{Name: "Owner", Email: "owner@example.test", Password: password})
		if err != nil {
			t.Fatal(err)
		}
		for _, catalogue := range [][]coresecurity.Permission{ledger, journal} {
			if _, err := installer.Install(scoped, catalogue, true); err != nil {
				t.Fatal(err)
			}
		}
		db, err := coredatabase.Scoped(scoped)
		if err != nil {
			t.Fatal(err)
		}
		var installed []entities.MemberPermission
		if err := db.Query().Model(&entities.MemberPermission{}).Where("module IN ?", []string{"ledger", "journal"}).Find(&installed); err != nil || len(installed) != 3 {
			t.Fatalf("installed tenant permissions = %d, %v", len(installed), err)
		}
		for _, permission := range installed {
			grant := entities.MemberPermissionUser{PermissionID: permission.ID, UserID: owner}
			grant.TenantID = db.TenantID
			if err := db.Create(&grant); err != nil {
				t.Fatal(err)
			}
		}
		release()
		tenants = append(tenants, tenant)
	}
	first, second := tenants[0], tenants[1]
	firstBefore, secondBefore := tenantCounts(t, enter, first), tenantCounts(t, enter, second)
	if firstBefore["ledger"] != (counts{2, 2, 2}) || firstBefore["journal"] != (counts{1, 1, 1}) || !sameCounts(firstBefore, secondBefore) {
		t.Fatalf("fixture counts: %v / %v", firstBefore, secondBefore)
	}

	t.Run("counting changes nothing", func(t *testing.T) {
		got, err := coreauthz.PrunablePermissions(ctx, app, "ledger")
		if err != nil || got != (core.PermissionPrune{Permissions: 2, RoleGrants: 2, UserGrants: 2}) {
			t.Fatalf("landlord prunable = %+v, %v", got, err)
		}
		scoped, release := enter(first)
		got, err = installer.Prunable(scoped, "ledger")
		release()
		if err != nil || got != (core.PermissionPrune{Permissions: 2, RoleGrants: 2, UserGrants: 2}) {
			t.Fatalf("organisation prunable = %+v, %v", got, err)
		}
		if after := landlordCounts(t); !sameCounts(after, landlordBefore) {
			t.Fatalf("counting changed the landlord: %v", after)
		}
		if after := tenantCounts(t, enter, first); !sameCounts(after, firstBefore) {
			t.Fatalf("counting changed the organisation: %v", after)
		}
	})

	t.Run("landlord", func(t *testing.T) {
		got, err := coreauthz.PrunePermissions(ctx, app, "ledger")
		if err != nil || got != (core.PermissionPrune{Permissions: 2, RoleGrants: 2, UserGrants: 2}) {
			t.Fatalf("landlord prune = %+v, %v", got, err)
		}
		after := landlordCounts(t)
		if after["ledger"] != (counts{}) {
			t.Fatalf("ledger rows or grants survived: %v", after["ledger"])
		}
		for module, before := range landlordBefore {
			if module != "ledger" && after[module] != before {
				t.Fatalf("landlord %s changed from %v to %v", module, before, after[module])
			}
		}
		// The landlord prune reaches no organisation.
		if now := tenantCounts(t, enter, first); !sameCounts(now, firstBefore) {
			t.Fatalf("landlord prune changed an organisation: %v", now)
		}
		// It is idempotent, which lets an interrupted purge resume.
		if again, err := coreauthz.PrunePermissions(ctx, app, "ledger"); err != nil || again != (core.PermissionPrune{}) {
			t.Fatalf("second landlord prune = %+v, %v", again, err)
		}
		for _, invalid := range []string{"", "Ledger", "ledger.entries", "ledger%"} {
			if _, err := coreauthz.PrunePermissions(ctx, app, invalid); err == nil {
				t.Errorf("landlord prune accepted owner %q", invalid)
			}
			if _, err := coreauthz.PrunablePermissions(ctx, app, invalid); err == nil {
				t.Errorf("landlord count accepted owner %q", invalid)
			}
		}
	})

	t.Run("one organisation", func(t *testing.T) {
		scoped, release := enter(first)
		got, err := installer.Prune(scoped, "ledger")
		release()
		if err != nil || got != (core.PermissionPrune{Permissions: 2, RoleGrants: 2, UserGrants: 2}) {
			t.Fatalf("organisation prune = %+v, %v", got, err)
		}
		after := tenantCounts(t, enter, first)
		if after["ledger"] != (counts{}) {
			t.Fatalf("ledger rows or grants survived: %v", after["ledger"])
		}
		for module, before := range firstBefore {
			if module != "ledger" && after[module] != before {
				t.Fatalf("organisation %s changed from %v to %v", module, before, after[module])
			}
		}
		// The other organisation shares the store and keeps every row.
		if other := tenantCounts(t, enter, second); !sameCounts(other, secondBefore) {
			t.Fatalf("another organisation's permissions changed: %v, want %v", other, secondBefore)
		}
		scoped, release = enter(first)
		defer release()
		if again, err := installer.Prune(scoped, "ledger"); err != nil || again != (core.PermissionPrune{}) {
			t.Fatalf("second organisation prune = %+v, %v", again, err)
		}
		// The kernel catalogues and malformed owners are refused.
		for _, refused := range []string{"access", "tenancy", "", "Ledger", "ledger.entries"} {
			if _, err := installer.Prune(scoped, refused); !errors.Is(err, core.ErrPermissionOutsideCatalogue) {
				t.Errorf("organisation prune of %q = %v", refused, err)
			}
			if _, err := installer.Prunable(scoped, refused); !errors.Is(err, core.ErrPermissionOutsideCatalogue) {
				t.Errorf("organisation count of %q = %v", refused, err)
			}
		}
		if now := tenantCounts(t, enter, first); !sameCounts(now, after) {
			t.Fatalf("a refused prune changed the organisation: %v", now)
		}
	})

	t.Run("requires a trusted organisation", func(t *testing.T) {
		if _, err := installer.Prune(ctx, "journal"); err == nil {
			t.Fatal("pruned without a tenant scope")
		}
		if now := tenantCounts(t, enter, second); !sameCounts(now, secondBefore) {
			t.Fatalf("an unscoped prune changed an organisation: %v", now)
		}
	})
}

// counts is one module's permission rows and the grants that name them.
type counts struct{ permissions, roleGrants, userGrants int64 }

func sameCounts(a, b map[string]counts) bool {
	if len(a) != len(b) {
		return false
	}
	for module, value := range a {
		if b[module] != value {
			return false
		}
	}
	return true
}

func landlordCounts(t *testing.T) map[string]counts {
	t.Helper()
	orm := facades.Orm().Query()
	var permissions []entities.Permission
	if err := orm.Find(&permissions); err != nil {
		t.Fatal(err)
	}
	out := map[string]counts{}
	for _, permission := range permissions {
		value := out[permission.Module]
		value.permissions++
		roles, err := facades.Orm().Query().Table("permission_role").Where("permission_id = ?", permission.ID).Count()
		if err != nil {
			t.Fatal(err)
		}
		users, err := facades.Orm().Query().Table("permission_user").Where("permission_id = ?", permission.ID).Count()
		if err != nil {
			t.Fatal(err)
		}
		value.roleGrants += roles
		value.userGrants += users
		out[permission.Module] = value
	}
	// A grant must never name a missing permission.
	for _, table := range []string{"permission_role", "permission_user"} {
		orphans, err := facades.Orm().Query().Table(table).Where("permission_id NOT IN (SELECT id FROM permissions)").Count()
		if err != nil || orphans != 0 {
			t.Fatalf("%s has %d orphaned grants: %v", table, orphans, err)
		}
	}
	return out
}

func tenantCounts(t *testing.T, enter func(uint) (context.Context, func()), tenant uint) map[string]counts {
	t.Helper()
	scoped, release := enter(tenant)
	defer release()
	db, err := coredatabase.Scoped(scoped)
	if err != nil {
		t.Fatal(err)
	}
	var permissions []entities.MemberPermission
	if err := db.Query().Model(&entities.MemberPermission{}).Find(&permissions); err != nil {
		t.Fatal(err)
	}
	out := map[string]counts{}
	known := make([]uint, 0, len(permissions))
	for _, permission := range permissions {
		known = append(known, permission.ID)
		value := out[permission.Module]
		value.permissions++
		roles, err := db.Query().Model(&entities.MemberPermissionRole{}).Where("permission_id = ?", permission.ID).Count()
		if err != nil {
			t.Fatal(err)
		}
		users, err := db.Query().Model(&entities.MemberPermissionUser{}).Where("permission_id = ?", permission.ID).Count()
		if err != nil {
			t.Fatal(err)
		}
		value.roleGrants += roles
		value.userGrants += users
		out[permission.Module] = value
	}
	for _, grant := range []any{&entities.MemberPermissionRole{}, &entities.MemberPermissionUser{}} {
		orphans, err := db.Query().Model(grant.(interface{ OwnerTenant() scope.TenantID })).Where("permission_id NOT IN ?", known).Count()
		if err != nil || orphans != 0 {
			t.Fatalf("organisation %d has %d orphaned grants: %v", tenant, orphans, err)
		}
	}
	return out
}
