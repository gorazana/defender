package repositories

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	frameworkconfig "github.com/goravel/framework/config"
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/foundation"
	frameworkfoundation "github.com/goravel/framework/foundation"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/testing/fakes"
)

func TestTrustedTenancyPermissionsUseOwningApplicationAndTenantAvailability(t *testing.T) {
	first := tenancyCatalogueApp(t,
		coresecurity.Permission{Name: "tenancy.profile.view", Available: coresecurity.TenantOnly},
		coresecurity.Permission{Name: "tenancy.profile.update", Available: coresecurity.Everywhere},
		coresecurity.Permission{Name: "tenancy.tenants.update", Available: coresecurity.InstallationOnly},
	)
	second := tenancyCatalogueApp(t,
		coresecurity.Permission{Name: "tenancy.profile.view", Available: coresecurity.InstallationOnly},
		coresecurity.Permission{Name: "tenancy.profile.export", Available: coresecurity.TenantOnly},
	)
	for _, tc := range []struct {
		name string
		app  foundation.Application
		want map[string]bool
	}{
		{"first", first, map[string]bool{"tenancy.profile.view": true, "tenancy.profile.update": true}},
		{"second", second, map[string]bool{"tenancy.profile.export": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trusted, err := registeredTenancyPermissions(tc.app)
			if err != nil || !reflect.DeepEqual(trusted, tc.want) {
				t.Fatalf("trusted catalogue crossed applications or availability: %v, %v", trusted, err)
			}
			for _, name := range []string{"tenancy.profile.view", "tenancy.profile.update", "tenancy.profile.export", "tenancy.tenants.update"} {
				if got := registeredPermissionAllowed(coresecurity.Permission{Name: name}, trusted); got != tc.want[name] {
					t.Fatalf("trusted admission for %s = %v", name, got)
				}
			}
		})
	}
}

func TestTrustedTenancyPermissionsFailClosedWithoutAValidRegistry(t *testing.T) {
	broken := fakes.App(t)
	brokenRegistry := module.NewRegistry(module.New([]byte(`{"schema":2}`)))
	module.Bind(broken, brokenRegistry)
	brokenRegistry.Providers(broken.MakeConfig())
	if err := brokenRegistry.Finalize(); err == nil {
		t.Fatal("invalid registry fixture finalized successfully")
	}
	for _, tc := range []struct {
		name string
		app  foundation.Application
		code string
	}{
		{"nil application", nil, "core.modules.unavailable"},
		{"missing registry", &frameworkfoundation.Application{Container: frameworkfoundation.NewContainer()}, "core.modules.unavailable"},
		{"invalid registry", broken, "core.module.invalid_manifest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trusted, err := registeredTenancyPermissions(tc.app)
			if trusted != nil || !errs.Is(err, tc.code) {
				t.Fatalf("unavailable catalogue admitted permissions: %v, %v", trusted, err)
			}
		})
	}
}

func tenancyCatalogueApp(t *testing.T, permissions ...coresecurity.Permission) foundation.Application {
	t.Helper()
	app := fakes.App(t)
	cfg := frameworkconfig.NewApplication(filepath.Join(t.TempDir(), "missing.env"))
	cfg.Add("core.capabilities", map[string]any{})
	app.Instance(binding.Config, cfg)
	core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Permission fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
	owner := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"tenancy","package":"example.test/tenancy","version":"1.0.0","core":%q,"title":"Tenancy","summary":"Permission fixture"}`, "^"+module.CoreVersion)))
	registry := module.NewRegistry(core, owner)
	module.Bind(app, registry)
	registry.Providers(cfg)
	coresecurity.Declarations.Add(module.For(app, "tenancy"), permissions...)
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	return app
}
