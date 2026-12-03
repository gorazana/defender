package documents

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

func TestMemberPermissionsRequireFinalizedHealthyOwningRegistry(t *testing.T) {
	first, registry := memberReadinessApp(t, "access.users.view")
	second, other := memberReadinessApp(t, "access.roles.view")
	if err := other.Finalize(); err != nil {
		t.Fatal(err)
	}
	installer := MemberPermissions{App: first}
	assertOther := func(t *testing.T) {
		t.Helper()
		got, err := (MemberPermissions{App: second}).registered()
		want := []security.Permission{{Name: "access.roles.view", Label: "Registered"}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("other application's healthy catalogue changed: %#v, %v", got, err)
		}
	}
	t.Run("prepared", func(t *testing.T) {
		if err := registry.Err(); err != nil {
			t.Fatalf("fixture must have a healthy prepared registry: %v", err)
		}
		if got, err := installer.registered(); got != nil || !errs.Is(err, "core.modules.not_finalized") {
			t.Fatalf("partial catalogue was readable: %#v, %v", got, err)
		}
		if added, err := installer.InstallRegistered(t.Context(), true); added != 0 || !errs.Is(err, "core.modules.not_finalized") {
			t.Fatalf("partial catalogue reached persistence: %d, %v", added, err)
		}
		assertOther(t)
	})
	t.Run("finalized", func(t *testing.T) {
		if err := registry.Finalize(); err != nil {
			t.Fatal(err)
		}
		got, err := installer.registered()
		want := []security.Permission{{Name: "access.users.view", Label: "Registered"}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("finalized catalogue = %#v, %v; want %#v", got, err, want)
		}
		assertOther(t)
	})
	t.Run("rejected late contribution", func(t *testing.T) {
		security.Declarations.Add(module.For(first, "access"), security.Permission{Name: "access.permissions.view"})
		if got, err := installer.registered(); got != nil || !errs.Is(err, "core.extension.finalized") {
			t.Fatalf("unhealthy catalogue remained readable: %#v, %v", got, err)
		}
		if added, err := installer.InstallRegistered(t.Context(), true); added != 0 || !errs.Is(err, "core.extension.finalized") {
			t.Fatalf("unhealthy catalogue reached persistence: %d, %v", added, err)
		}
		assertOther(t)
	})
}

func memberReadinessApp(t *testing.T, name string) (foundation.Application, *module.Registry) {
	t.Helper()
	app := fakes.App(t)
	cfg := app.MakeConfig()
	cfg.Add("core.capabilities", map[string]string{})
	core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Readiness fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
	owner := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"access","package":"example.test/access","version":"1.0.0","core":%q,"title":"Access","summary":"Readiness fixture"}`, "^"+module.CoreVersion)))
	registry := module.NewRegistry(core, owner)
	module.Bind(app, registry)
	registry.Providers(cfg)
	security.Declarations.Add(module.For(app, "access"), security.Permission{Name: name, Label: "Registered"})
	return app, registry
}
