package repositories

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/goravel/framework/contracts/foundation"

	"github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/testing/fakes"
)

func TestTrustedTenancyPermissionsRequireFinalizedHealthyOwningRegistry(t *testing.T) {
	first, registry := trustedReadinessApp(t, "tenancy.profile.view")
	second, other := trustedReadinessApp(t, "tenancy.profile.update")
	if err := other.Finalize(); err != nil {
		t.Fatal(err)
	}
	definitions := []security.Permission{{Name: "tenancy.profile.view", Label: "Registered"}}
	assertOther := func(t *testing.T) {
		t.Helper()
		got, err := registeredTenancyPermissions(second)
		if err != nil || !reflect.DeepEqual(got, map[string]bool{"tenancy.profile.update": true}) {
			t.Fatalf("other application's trusted catalogue changed: %#v, %v", got, err)
		}
	}
	t.Run("prepared", func(t *testing.T) {
		if err := registry.Err(); err != nil {
			t.Fatalf("fixture must have a healthy prepared registry: %v", err)
		}
		if got, err := registeredTenancyPermissions(first); got != nil || !errs.Is(err, "core.modules.not_finalized") {
			t.Fatalf("partial catalogue admitted trusted permissions: %#v, %v", got, err)
		}
		if added, err := InstallRegisteredPermissions(t.Context(), first, definitions, true); added != 0 || !errs.Is(err, "core.modules.not_finalized") {
			t.Fatalf("partial trusted catalogue reached persistence: %d, %v", added, err)
		}
		assertOther(t)
	})
	t.Run("finalized", func(t *testing.T) {
		if err := registry.Finalize(); err != nil {
			t.Fatal(err)
		}
		got, err := registeredTenancyPermissions(first)
		if err != nil || !reflect.DeepEqual(got, map[string]bool{"tenancy.profile.view": true}) {
			t.Fatalf("finalized trusted catalogue = %#v, %v", got, err)
		}
		assertOther(t)
	})
	t.Run("rejected late contribution", func(t *testing.T) {
		security.Declarations.Add(module.For(first, "tenancy"), security.Permission{Name: "tenancy.profile.export"})
		if got, err := registeredTenancyPermissions(first); got != nil || !errs.Is(err, "core.extension.finalized") {
			t.Fatalf("unhealthy trusted catalogue remained readable: %#v, %v", got, err)
		}
		if added, err := InstallRegisteredPermissions(t.Context(), first, definitions, true); added != 0 || !errs.Is(err, "core.extension.finalized") {
			t.Fatalf("unhealthy trusted catalogue reached persistence: %d, %v", added, err)
		}
		assertOther(t)
	})
}

func trustedReadinessApp(t *testing.T, name string) (foundation.Application, *module.Registry) {
	t.Helper()
	app := fakes.App(t)
	cfg := app.MakeConfig()
	cfg.Add("core.capabilities", map[string]string{})
	core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Readiness fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
	owner := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"tenancy","package":"example.test/tenancy","version":"1.0.0","core":%q,"title":"Tenancy","summary":"Readiness fixture"}`, "^"+module.CoreVersion)))
	registry := module.NewRegistry(core, owner)
	module.Bind(app, registry)
	registry.Providers(cfg)
	security.Declarations.Add(module.For(app, "tenancy"), security.Permission{Name: name, Label: "Registered"})
	return app, registry
}
