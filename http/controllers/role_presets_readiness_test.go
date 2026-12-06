package controllers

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
	"github.com/gorazana/defender/access"
)

func TestRuntimeRolePresetsRequireFinalizedHealthyOwningRegistry(t *testing.T) {
	first, registry := rolePresetReadinessApp(t, "access.users.view")
	second, other := rolePresetReadinessApp(t, "access.roles.view")
	if err := other.Finalize(); err != nil {
		t.Fatal(err)
	}
	want := []access.RolePreset{{Key: "records_officer", Permissions: []string{"access.users.view"}}}
	assertOther := func(t *testing.T) {
		t.Helper()
		got, err := registeredRolePresets(second)
		otherWant := []access.RolePreset{{Key: "records_officer", Permissions: []string{"access.roles.view"}}}
		if err != nil || !reflect.DeepEqual(got, otherWant) {
			t.Fatalf("other application's presets changed: %#v, %v", got, err)
		}
	}
	t.Run("prepared", func(t *testing.T) {
		if err := registry.Err(); err != nil {
			t.Fatalf("fixture must have a healthy prepared registry: %v", err)
		}
		// The provider's existing boot validation is deliberately available
		// before Finalize; runtime presentation has a later readiness boundary.
		if got, err := access.Presets(registry); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("boot-time preset validation changed: %#v, %v", got, err)
		}
		if got, err := registeredRolePresets(first); got != nil || !errs.Is(err, "core.modules.not_finalized") {
			t.Fatalf("partial presets reached runtime: %#v, %v", got, err)
		}
		assertOther(t)
	})
	t.Run("finalized", func(t *testing.T) {
		if err := registry.Finalize(); err != nil {
			t.Fatal(err)
		}
		if got, err := registeredRolePresets(first); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("finalized runtime presets = %#v, %v; want %#v", got, err, want)
		}
		assertOther(t)
	})
	t.Run("rejected late contribution", func(t *testing.T) {
		security.Declarations.Add(module.For(first, "access"), security.Permission{Name: "access.permissions.view"})
		if got, err := registeredRolePresets(first); got != nil || !errs.Is(err, "core.extension.finalized") {
			t.Fatalf("unhealthy presets remained readable: %#v, %v", got, err)
		}
		assertOther(t)
	})
}

func rolePresetReadinessApp(t *testing.T, name string) (foundation.Application, *module.Registry) {
	t.Helper()
	app := fakes.App(t)
	cfg := app.MakeConfig()
	cfg.Add("core.capabilities", map[string]string{})
	core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Readiness fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
	owner := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"access","package":"example.test/access","version":"1.0.0","core":%q,"title":"Access","summary":"Readiness fixture"}`, "^"+module.CoreVersion)))
	registry := module.NewRegistry(core, owner)
	module.Bind(app, registry)
	registry.Providers(cfg)
	security.Declarations.Add(module.For(app, "access"), security.Permission{Name: name})
	access.RolePresets.Add(module.For(app, "access"), access.RolePreset{Key: "records_officer", Permissions: []string{name}})
	return app, registry
}
