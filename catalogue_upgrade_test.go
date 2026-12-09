package defender_test

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/goravel/framework/contracts/binding"
	frameworkconsole "github.com/goravel/framework/contracts/console"
	"github.com/goravel/framework/contracts/database/orm"
	"github.com/goravel/framework/contracts/database/schema"
	"github.com/goravel/framework/contracts/foundation"
	frameworkfoundation "github.com/goravel/framework/foundation"
	coreconsole "github.com/gorazana/core/console"
	"github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/contracts/tenancy"
	tenancyfake "github.com/gorazana/core/contracts/tenancy/fake"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/database/seeders"
)

// Only the Artisan invocation context is synthetic. Handle uses Core's
// production modules:apply and Defender's real SQLite authorization store.
type catalogueApplyContext struct {
	frameworkconsole.Context
	ctx       context.Context
	installed string
}

func (c catalogueApplyContext) Deadline() (time.Time, bool) { return c.ctx.Deadline() }
func (c catalogueApplyContext) Done() <-chan struct{}       { return c.ctx.Done() }
func (c catalogueApplyContext) Err() error                  { return c.ctx.Err() }
func (c catalogueApplyContext) Value(key any) any           { return c.ctx.Value(key) }
func (catalogueApplyContext) Info(string)                   {}
func (c catalogueApplyContext) Option(key string) string {
	if key == "installed" {
		return c.installed
	}
	return ""
}

func catalogueUpgradeRegistry(t *testing.T, app foundation.Application, version string, reports []security.Permission) {
	t.Helper()
	descriptor := func(key, pkg, version string) module.Module {
		return module.New([]byte(fmt.Sprintf(`{"schema":2,"key":%q,"package":%q,"version":%q,"core":%q,"title":%q,"summary":"Catalogue upgrade fixture"}`, key, pkg, version, "^"+module.CoreVersion, key)))
	}
	// These metadata-only descriptors are a lifecycle-command fixture;
	// the database and checker are real, already bound to the app.
	registry := module.NewRegistry(
		descriptor("core", "github.com/gorazana/core", module.CoreVersion),
		descriptor("access", "github.com/gorazana/defender", "0.6.0"),
		descriptor("reports", "example.test/reports", version),
	)
	module.Bind(app, registry)
	for _, p := range registry.Providers(app.MakeConfig()) {
		p.Register(app)
	}
	security.Declarations.Add(module.For(app, "core"), security.Permission{Name: "core.home.view", Label: "Home", Available: security.Everywhere})
	security.Declarations.Add(module.For(app, "access"),
		security.Permission{Name: "access.dashboard.view", Label: "Dashboard", Available: security.Everywhere},
		security.Permission{Name: "access.users.view", Label: "Users", Available: security.Everywhere})
	security.Declarations.Add(module.For(app, "reports"), reports...)
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
}

// catalogueStoreSchema is the schema modules:apply's scoped-migration step
// (migrate:scoped, ADR-23 R48) uses on the single store: it creates only
// core_scoped_migrations; no fixture module declares a scoped migration.
type catalogueStoreSchema struct {
	schema.Schema
	db  *sql.DB
	orm orm.Orm
}

func (s catalogueStoreSchema) Connection(string) schema.Schema { return s }
func (s catalogueStoreSchema) Orm() orm.Orm                    { return s.orm }
func (s catalogueStoreSchema) HasTable(table string) bool {
	var n int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", table).Scan(&n)
	return n > 0
}
func (s catalogueStoreSchema) Create(table string, _ func(schema.Blueprint)) error {
	if table != "core_scoped_migrations" {
		return fmt.Errorf("fixture schema creates only core_scoped_migrations, not %s", table)
	}
	_, err := s.db.Exec("CREATE TABLE core_scoped_migrations(signature VARCHAR(255) PRIMARY KEY, applied_at TIMESTAMP)")
	return err
}

func TestModuleUpgradeAddsCatalogueRowWithoutGrant(t *testing.T) {
	db, _ := homeUpgradeStore(t, "", "core")
	app := frameworkfoundation.App
	app.Instance(binding.Schema, catalogueStoreSchema{db: db, orm: app.MakeOrm()})
	app.Instance(security.CatalogueBinding, repositories.Catalogue{})
	// An installation with no tenant yet: modules:apply's catalogue sync
	// walks tenancy.tenants after the installation (ADR-23 R42 step 2), and
	// this fixture holds only the installation tables. Tenant catalogues are
	// covered by the Catalogue contract suite (security/ports_contract_test.go).
	app.Instance(tenancy.TenantsBinding, tenancyfake.NewTenants())
	// Supply the remaining columns of the real Defender catalogue and
	// role schema in this disposable fixture. Existing grants are retained.
	for _, statement := range []string{
		"ALTER TABLE permissions ADD COLUMN description TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE permissions ADD COLUMN created_at TIMESTAMP NOT NULL DEFAULT '2026-01-01 00:00:00'",
		"ALTER TABLE permissions ADD COLUMN updated_at TIMESTAMP NOT NULL DEFAULT '2026-01-01 00:00:00'",
		"ALTER TABLE roles ADD COLUMN name TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE roles ADD COLUMN display_name TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE roles ADD COLUMN description TEXT NOT NULL DEFAULT ''",
		"ALTER TABLE roles ADD COLUMN created_at TIMESTAMP NOT NULL DEFAULT '2026-01-01 00:00:00'",
		"ALTER TABLE roles ADD COLUMN updated_at TIMESTAMP NOT NULL DEFAULT '2026-01-01 00:00:00'",
		"UPDATE roles SET name='administrator', display_name='Administrator' WHERE id=1",
		"UPDATE roles SET name='editor', display_name='Editor' WHERE id=2",
		"UPDATE roles SET name='member', display_name='Member' WHERE id=3",
		"CREATE UNIQUE INDEX roles_name ON roles(name)",
		"CREATE TABLE core_module_versions (module VARCHAR(32) PRIMARY KEY,version VARCHAR(64) NOT NULL,applied_at TIMESTAMP NOT NULL)",
	} {
		homeExec(t, db, statement)
	}
	initial := security.Permission{Name: "reports.definitions.view", Label: "View reports", Available: security.InstallationOnly}
	added := security.Permission{Name: "reports.definitions.export", Label: "Export reports", Available: security.InstallationOnly}
	tenantOnly := security.Permission{Name: "reports.tenant.view", Label: "Tenant reports", Available: security.TenantOnly}
	catalogueUpgradeRegistry(t, app, "1.0.0", []security.Permission{initial, tenantOnly})
	runner := &coreconsole.ModulesApply{App: app}
	if err := runner.Handle(catalogueApplyContext{ctx: t.Context(), installed: "core,access,reports"}); err != nil {
		t.Fatal(err)
	}
	if err := (&seeders.RoleSeeder{}).Run(); err != nil {
		t.Fatal(err)
	}
	// Installation policy explicitly granted the old row to the admin.
	if got := homeRows(t, db, "SELECT r.name FROM permission_role pr JOIN permissions p ON p.id=pr.permission_id JOIN roles r ON r.id=pr.role_id WHERE p.name='reports.definitions.view' ORDER BY r.name"); !reflect.DeepEqual(got, [][]string{{"administrator"}}) {
		t.Fatalf("initial role policy: %v", got)
	}
	// There is also an existing direct grant. An ordinary package upgrade
	// must not modify any role or direct-user assignment.
	homeExec(t, db, "INSERT INTO permission_user(permission_id,user_id) SELECT id,5 FROM permissions WHERE name='reports.definitions.view'")
	roleGrants := homeRows(t, db, "SELECT permission_id,role_id FROM permission_role ORDER BY 1,2")
	userGrants := homeRows(t, db, "SELECT permission_id,user_id FROM permission_user ORDER BY 1,2")
	// Simulate an installed package's new version and registry after boot.
	catalogueUpgradeRegistry(t, app, "1.1.0", []security.Permission{initial, added, tenantOnly})
	if err := runner.Handle(catalogueApplyContext{ctx: t.Context()}); err != nil {
		t.Fatal(err)
	}
	assert := func() {
		t.Helper()
		if got := homeRows(t, db, "SELECT name,module FROM permissions WHERE module='reports' ORDER BY name"); !reflect.DeepEqual(got, [][]string{{added.Name, "reports"}, {initial.Name, "reports"}}) {
			t.Fatalf("installation catalogue after upgrade: %v", got)
		}
		if got := homeRows(t, db, "SELECT version FROM core_module_versions WHERE module='reports'"); !reflect.DeepEqual(got, [][]string{{"1.1.0"}}) {
			t.Fatalf("applied version: %v", got)
		}
		if got := homeRows(t, db, "SELECT permission_id,role_id FROM permission_role ORDER BY 1,2"); !reflect.DeepEqual(got, roleGrants) {
			t.Fatalf("upgrade changed role grants: %v", got)
		}
		if got := homeRows(t, db, "SELECT permission_id,user_id FROM permission_user ORDER BY 1,2"); !reflect.DeepEqual(got, userGrants) {
			t.Fatalf("upgrade changed direct grants: %v", got)
		}
	}
	assert()
	if err := runner.Handle(catalogueApplyContext{ctx: t.Context()}); err != nil {
		t.Fatal(err)
	}
	assert()
}
