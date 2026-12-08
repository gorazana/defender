// Package prune covers RS2-3.3: module:purge removes one module's permission
// rows and grants from the landlord and from each organisation, and nothing
// else, through security.Catalogue.Prune (ADR-23 R42). Both organisations
// here share one store.
package prune_test

import (
	"context"
	"fmt"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/contracts/tenancy"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"path/filepath"
	"testing"
	"time"

	accessfixture "app/tests/packages/access/feature/fixture"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/testing/accounttest"
)

const password = "Synthetic-prune-access-519!"

// Both catalogues (landlord and organisation) hold these permissions.
var (
	ledger = []coresecurity.Permission{
		{Name: "ledger.entries.view", Label: "View ledger entries", Available: coresecurity.Everywhere},
		{Name: "ledger.entries.manage", Label: "Manage ledger entries", Available: coresecurity.Everywhere},
	}
	journal = []coresecurity.Permission{{Name: "journal.pages.view", Label: "View journal pages", Available: coresecurity.Everywhere}}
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
	// Inviting the owners needs a mailer that keeps its links (R59.7.5).
	accessfixture.InstallMail(app)
	for _, command := range []string{"migrate", accessfixture.InstallModulesCommand(t, app), "db:seed"} {
		if err := app.MakeArtisan().Call(command); err != nil {
			t.Fatal(command, err)
		}
	}
	ctx := t.Context()
	orm := facades.Orm().WithContext(ctx)
	catalogue, err := facades.Resolve[coresecurity.Catalogue](coresecurity.CatalogueBinding)
	if err != nil {
		t.Fatal(err)
	}
	// prune applies or only counts in ctx's realm (tenant 0: the landlord).
	prune := func(ctx context.Context, module string, apply bool) (coresecurity.Pruned, error) {
		return catalogue.Prune(ctx, module, nil, apply)
	}

	// Landlord: two modules' permissions, each granted to a role and directly
	// to the operator.
	for _, owner := range []struct {
		owner       string
		definitions []coresecurity.Permission
	}{
		{"ledger", ledger}, {"journal", journal},
	} {
		if _, err := catalogue.Sync(ctx, owner.owner, owner.definitions); err != nil {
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
	browser := accounttest.SignIn(t, app, "localhost", "platform@example.test", password)
	operations, err := facades.Resolve[tenancy.Tenants](tenancy.TenantsBinding)
	if err != nil {
		t.Fatal(err)
	}
	owners, err := facades.Resolve[coresecurity.Accounts](coresecurity.AccountsBinding)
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
		// The owner's invitation links to the organisation's host.
		browser.JSON("POST", fmt.Sprintf("/api/admin/tenants/%d/domains", tenant), map[string]any{"host": slug + ".example.test"}, 204)
		if err := app.MakeArtisan().Call(fmt.Sprintf("tenant:migrate --tenant=%d", tenant)); err != nil {
			t.Fatal(err)
		}
		scoped, release := enter(tenant)
		// The owner is invited (ADR-23 R43); Sync grants what it adds to
		// the owner role, as the old installer's grantOwner did.
		owner, err := owners.Invite(scoped, coresecurity.Invitation{Name: "Owner", Email: "owner@example.test", Owner: true})
		if err != nil {
			t.Fatal(err)
		}
		for module, declared := range map[string][]coresecurity.Permission{"ledger": ledger, "journal": journal} {
			if _, err := catalogue.Sync(scoped, module, declared); err != nil {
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
			grant := entities.MemberPermissionUser{PermissionID: permission.ID, UserID: uint(owner.Account)}
			grant.TenantID = db.Tenant()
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

	// Pruned counts role and direct grants together (security.Pruned.Grants).
	t.Run("counting changes nothing", func(t *testing.T) {
		got, err := prune(ctx, "ledger", false)
		if err != nil || got != (coresecurity.Pruned{Permissions: 2, Grants: 4}) {
			t.Fatalf("landlord prunable = %+v, %v", got, err)
		}
		scoped, release := enter(first)
		got, err = prune(scoped, "ledger", false)
		release()
		if err != nil || got != (coresecurity.Pruned{Permissions: 2, Grants: 4}) {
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
		got, err := prune(ctx, "ledger", true)
		if err != nil || got != (coresecurity.Pruned{Permissions: 2, Grants: 4}) {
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
		if again, err := prune(ctx, "ledger", true); err != nil || again != (coresecurity.Pruned{}) {
			t.Fatalf("second landlord prune = %+v, %v", again, err)
		}
		for _, invalid := range []string{"", "Ledger", "ledger.entries", "ledger%"} {
			if _, err := prune(ctx, invalid, true); err == nil {
				t.Errorf("landlord prune accepted owner %q", invalid)
			}
			if _, err := prune(ctx, invalid, false); err == nil {
				t.Errorf("landlord count accepted owner %q", invalid)
			}
		}
	})

	t.Run("one organisation", func(t *testing.T) {
		scoped, release := enter(first)
		got, err := prune(scoped, "ledger", true)
		release()
		if err != nil || got != (coresecurity.Pruned{Permissions: 2, Grants: 4}) {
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
		if again, err := prune(scoped, "ledger", true); err != nil || again != (coresecurity.Pruned{}) {
			t.Fatalf("second organisation prune = %+v, %v", again, err)
		}
		// Malformed owners are refused (errs.Invalid). Whether the port
		// also refuses a kernel catalogue ("access", "tenancy") is not ruled
		// for security.Catalogue.Prune (ADR-23 R42: only module:purge of a
		// removed module calls it); see defender#5.
		for _, refused := range []string{"", "Ledger", "ledger.entries"} {
			if _, err := prune(scoped, refused, true); errs.KindOf(err) != errs.Invalid {
				t.Errorf("organisation prune of %q = %v", refused, err)
			}
			if _, err := prune(scoped, refused, false); errs.KindOf(err) != errs.Invalid {
				t.Errorf("organisation count of %q = %v", refused, err)
			}
		}
		if now := tenantCounts(t, enter, first); !sameCounts(now, after) {
			t.Fatalf("a refused prune changed the organisation: %v", now)
		}
	})

	// Without a tenant in scope the port prunes the landlord catalogue
	// (tenant 0 = installation, ADR-23 R42), never an organisation's.
	t.Run("an unscoped prune reaches no organisation", func(t *testing.T) {
		if got, err := prune(ctx, "journal", true); err != nil || got != (coresecurity.Pruned{Permissions: 1, Grants: 2}) {
			t.Fatalf("unscoped prune = %+v, %v", got, err)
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
