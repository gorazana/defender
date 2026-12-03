package providers

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	frameworkconfig "github.com/goravel/framework/config"
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/foundation"

	"github.com/gorazana/core/contracts/settings"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/defender/security"
)

func TestMFARequirementRetainsItsDefaultAndEditingPolicyInItsApplication(t *testing.T) {
	t.Setenv("APP_KEY", "0123456789abcdef0123456789abcdef")
	var registries [2]*module.Registry
	for i := range registries {
		cfg := frameworkconfig.NewApplication(filepath.Join(t.TempDir(), "missing.env"))
		cfg.Add("core.capabilities", map[string]string{})
		app := &foundation.Application{Container: foundation.NewContainer()}
		app.Instance(binding.Config, cfg)
		core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"core.title","summary":"core.summary"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
		access := module.New([]byte(`{"schema":2,"key":"access","package":"github.com/gorazana/defender","version":"0.5.0","core":"^0.8.0","title":"access.title","summary":"access.summary"}`))
		r := module.NewRegistry(core, access)
		module.Bind(app, r)
		r.Providers(cfg)
		if i == 0 {
			registerSecuritySettings(module.For(app, "access"))
		}
		if err := r.Finalize(); err != nil {
			t.Fatal(err)
		}
		registries[i] = r
	}
	definition, found := settings.Definitions.Get(registries[0], security.TwoFactorRequiredSetting)
	if !found {
		t.Fatal("MFA-required setting was not registered for its owning application")
	}
	defaultValue, boolean := definition.Default.(bool)
	if definition.Type != settings.TypeBool || !boolean || defaultValue {
		t.Fatalf("MFA requirement's false default changed type or value: %#v", definition)
	}
	if !slices.Equal(definition.Levels, []string{"installation", "tenant"}) || definition.Edit != "access.security_policy.manage" {
		t.Fatalf("MFA requirement's editing policy changed: %#v", definition)
	}
	if definition.Secret || definition.Personal || definition.Validate != nil || len(definition.Options) != 0 {
		t.Fatalf("MFA requirement acquired unrelated restrictions: %#v", definition)
	}
	if got := settings.Definitions.All(registries[1]); len(got) != 0 {
		t.Fatalf("MFA setting leaked into another application: %#v", got)
	}
}
