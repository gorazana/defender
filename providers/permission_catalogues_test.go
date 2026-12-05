package providers

import (
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"testing/fstest"

	frameworkconfig "github.com/goravel/framework/config"
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"
	contractshttp "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/contracts/route"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/database"
	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/seeders"
	"github.com/gorazana/defender/security"
)

func TestAccessProviderKeepsDeclarationsAndTenantCatalogue(t *testing.T) {
	first := []coresecurity.Permission{
		{Name: "access.users.view", Label: "Tenant users", Available: coresecurity.TenantOnly},
		{Name: "access.users.create", Label: "Platform users", Available: coresecurity.InstallationOnly},
		{Name: "access.roles.view", Label: "All roles", Available: coresecurity.Everywhere},
	}
	second := []coresecurity.Permission{
		{Name: "access.users.view", Label: "Other platform users", Available: coresecurity.InstallationOnly},
		{Name: "access.users.create", Label: "Other tenant users", Available: coresecurity.TenantOnly},
		{Name: "access.permissions.view", Label: "Other permissions", Available: coresecurity.Everywhere},
	}
	wantFirst, wantSecond := slices.Clone(first), slices.Clone(second)
	firstApp, firstRegistry, firstPasswords := permissionProviderApp(t, first)
	secondApp, secondRegistry, secondPasswords := permissionProviderApp(t, second)
	// Registrations and captured account inputs own their values. A later
	// caller mutation must not change either application's catalogue.
	first[0].Name = "access.changed.view"
	second[1].Label = "Changed later"
	for _, tc := range []struct {
		name         string
		app          foundation.Application
		registry     *module.Registry
		passwords    *permissionPasswords
		declarations []coresecurity.Permission
		tenant       []coresecurity.Permission
	}{
		{"first", firstApp, firstRegistry, firstPasswords, wantFirst, []coresecurity.Permission{wantFirst[0], wantFirst[2]}},
		{"second", secondApp, secondRegistry, secondPasswords, wantSecond, []coresecurity.Permission{wantSecond[1], wantSecond[2]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := coresecurity.Declarations.ByOwner(tc.registry, "access"); !reflect.DeepEqual(got, tc.declarations) {
				t.Fatalf("declared permissions = %#v; want %#v", got, tc.declarations)
			}
			registered := database.Seeders.ByOwner(tc.registry, "access")
			if len(registered) != 3 {
				t.Fatalf("seeder count = %d; want roles, users and entry seeder only", len(registered))
			}
			if _, ok := registered[0].(*seeders.RoleSeeder); !ok {
				t.Fatalf("role seeder order changed: %T", registered[0])
			}
			if _, ok := registered[1].(*seeders.UserSeeder); !ok {
				t.Fatalf("user seeder order changed: %T", registered[1])
			}
			if _, ok := registered[2].(*seeders.DatabaseSeeder); !ok {
				t.Fatalf("database seeder order changed: %T", registered[2])
			}
			value, err := tc.app.Make(corecontracts.TenantAccountsBinding)
			if err != nil {
				t.Fatal(err)
			}
			accounts, ok := value.(*security.TenantAccounts)
			if !ok || accounts.Passwords != tc.passwords || !reflect.DeepEqual(accounts.Definitions, tc.tenant) {
				t.Fatalf("tenant account catalogue or owning application changed: %#v; want %#v", value, tc.tenant)
			}
		})
	}
}

type permissionPasswords struct{ contracts.PasswordHasher }

type permissionRouteTable struct {
	route.Route
	infos []contractshttp.Info
}

func (r *permissionRouteTable) GetRoutes() []contractshttp.Info { return slices.Clone(r.infos) }

func permissionProviderApp(t *testing.T, declarations []coresecurity.Permission) (foundation.Application, *module.Registry, *permissionPasswords) {
	t.Helper()
	t.Setenv("APP_KEY", "0123456789abcdef0123456789abcdef")
	app := fakes.App(t)
	cfg := frameworkconfig.NewApplication(filepath.Join(t.TempDir(), "missing.env"))
	cfg.Add("core.capabilities", map[string]string{})
	cfg.Add("session.lifetime", 120)
	app.Instance(binding.Config, cfg)
	core := module.New([]byte(`{"schema":2,"key":"core","package":"github.com/gorazana/core","version":"` + module.CoreVersion + `","core":"^` + module.CoreVersion + `","title":"Core","summary":"Permission fixture"}`))
	owner := module.New([]byte(`{"schema":2,"key":"access","package":"github.com/gorazana/defender","version":"0.5.0","core":"^` + module.CoreVersion + `","title":"Access","summary":"Permission fixture"}`))
	registry := module.NewRegistry(core, owner)
	module.Bind(app, registry)
	routes := &permissionRouteTable{}
	app.Instance(binding.Route, routes)
	provider := &AccessProvider{
		Permissions: declarations,
		Catalogue:   fstest.MapFS{"en.json": &fstest.MapFile{Data: []byte(`{}`)}},
		Routes: []func(route.Router){func(route.Router) {
			// Register's unrelated route policies need owned endpoints before
			// Finalize. Route behavior is covered by the existing route suites.
			for _, rule := range pipeline.RouteRules.ByOwner(registry, "access") {
				routes.infos = append(routes.infos, contractshttp.Info{Method: rule.Method, Path: rule.Path})
			}
		}},
	}
	if err := provider.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	registry.Providers(cfg)
	provider.Register(app)
	for _, register := range pipeline.Routes.ByOwner(registry, "access") {
		register(routes)
	}
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	passwords := &permissionPasswords{}
	app.Instance(contracts.PasswordHasherBinding, passwords)
	return app, registry, passwords
}
