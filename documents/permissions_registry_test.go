package documents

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

func TestMemberPermissionsReadOwningApplicationTenantCatalogue(t *testing.T) {
	firstPermissions := []coresecurity.Permission{
		{Name: "access.users.view", Label: "users.view", Available: coresecurity.TenantOnly},
		{Name: "access.roles.view", Label: "roles.view", Available: coresecurity.Everywhere},
		{Name: "access.platform_users.view", Available: coresecurity.InstallationOnly},
	}
	secondPermissions := []coresecurity.Permission{
		{Name: "access.users.view", Available: coresecurity.InstallationOnly},
		{Name: "access.permissions.view", Label: "permissions.view", Available: coresecurity.Everywhere},
	}
	first := MemberPermissions{App: memberPermissionApp(t, firstPermissions...)}
	second := MemberPermissions{App: memberPermissionApp(t, secondPermissions...)}
	for _, tc := range []struct {
		name      string
		installer MemberPermissions
		want      []coresecurity.Permission
	}{
		{"first", first, firstPermissions[:2]},
		{"second", second, secondPermissions[1:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.installer.registered()
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("owning tenant catalogue = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

func TestMemberPermissionsRefuseMissingRegistryBeforeInstalling(t *testing.T) {
	for _, tc := range []struct {
		name string
		app  foundation.Application
	}{
		{"zero value", nil},
		{"missing registry", &frameworkfoundation.Application{Container: frameworkfoundation.NewContainer()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installer := MemberPermissions{App: tc.app}
			if added, err := installer.InstallRegistered(t.Context(), true); added != 0 || !errs.Is(err, "core.modules.unavailable") {
				t.Fatalf("missing registry silently succeeded or reached persistence: %d, %v", added, err)
			}
		})
	}
}

func memberPermissionApp(t *testing.T, permissions ...coresecurity.Permission) foundation.Application {
	t.Helper()
	app := fakes.App(t)
	cfg := frameworkconfig.NewApplication(filepath.Join(t.TempDir(), "missing.env"))
	cfg.Add("core.capabilities", map[string]any{})
	app.Instance(binding.Config, cfg)
	core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Permission fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
	owner := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"access","package":"example.test/access","version":"1.0.0","core":%q,"title":"Access","summary":"Permission fixture"}`, "^"+module.CoreVersion)))
	registry := module.NewRegistry(core, owner)
	module.Bind(app, registry)
	registry.Providers(cfg)
	coresecurity.Declarations.Add(module.For(app, "access"), permissions...)
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	return app
}
