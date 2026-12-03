package repositories

import (
	"reflect"
	"testing"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/config"
	"github.com/goravel/framework/contracts/foundation"
	frameworkfoundation "github.com/goravel/framework/foundation"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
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
	module.Bind(broken, module.NewRegistry(module.New([]byte(`{"schema":2}`))))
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
	cfg := &tenancyCatalogueConfig{}
	app.Instance(binding.Config, cfg)
	registry := module.NewRegistry(module.New([]byte(`{"schema":2,"key":"tenancy","package":"example.test/tenancy","version":"1.0.0","core":"^0.8.0","title":"Tenancy","summary":"Permission fixture"}`)))
	module.Bind(app, registry)
	registry.Providers(cfg)
	coresecurity.Declarations.Add(module.For(app, "tenancy"), permissions...)
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	return app
}

type tenancyCatalogueConfig struct{ config.Config }

func (*tenancyCatalogueConfig) Get(key string, defaults ...any) any {
	if key == "core.capabilities" {
		return map[string]any{}
	}
	if len(defaults) != 0 {
		return defaults[0]
	}
	return nil
}
