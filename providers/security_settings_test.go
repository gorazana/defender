package providers

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	frameworkconfig "github.com/goravel/framework/config"
	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/foundation"

	"github.com/gorazana/core/contracts/settings"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/defender/security"
)

func securitySettingRegistries(t *testing.T) [2]*module.Registry {
	t.Helper()
	t.Setenv("APP_KEY", "0123456789abcdef0123456789abcdef")
	var registries [2]*module.Registry
	for i := range registries {
		cfg := frameworkconfig.NewApplication(filepath.Join(t.TempDir(), "missing.env"))
		cfg.Add("core.capabilities", map[string]string{})
		app := &foundation.Application{Container: foundation.NewContainer()}
		app.Instance(binding.Config, cfg)
		core := module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"core.title","summary":"core.summary"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))
		access := module.New([]byte(`{"schema":2,"key":"access","package":"github.com/gorazana/defender","version":"0.6.0","core":"^0.9.0","title":"access.title","summary":"access.summary"}`))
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
	return registries
}

func TestMFARequirementRetainsItsDefaultAndEditingPolicyInItsApplication(t *testing.T) {
	registries := securitySettingRegistries(t)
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

func TestMFARolePolicyRetainsItsDefaultEditingPolicyAndUnicodeBound(t *testing.T) {
	registries := securitySettingRegistries(t)
	definition, found := settings.Definitions.Get(registries[0], security.TwoFactorRolesSetting)
	if !found {
		t.Fatal("MFA role policy was not registered for its owning application")
	}
	defaultValue, text := definition.Default.(string)
	if definition.Type != settings.TypeString || !text || defaultValue != "" || definition.Validate == nil {
		t.Fatalf("MFA role policy's type, empty default or bounds changed: %#v", definition)
	}
	if !slices.Equal(definition.Levels, []string{"installation", "tenant"}) || definition.Edit != "access.security_policy.manage" {
		t.Fatalf("MFA role policy's editing policy changed: %#v", definition)
	}
	if definition.Secret || definition.Personal || len(definition.Options) != 0 {
		t.Fatalf("MFA role policy acquired unrelated restrictions: %#v", definition)
	}
	if _, found := settings.Definitions.Get(registries[1], security.TwoFactorRolesSetting); found {
		t.Fatal("MFA role policy leaked into another application")
	}
	for _, test := range []struct {
		name  string
		value any
		code  string
	}{
		{"empty", "", ""},
		{"whitespace", " \t\n", ""},
		{"500 ASCII", strings.Repeat("a", 500), ""},
		{"501 ASCII", strings.Repeat("a", 501), "core.settings.length"},
		{"500 Unicode", strings.Repeat("é", 500), ""},
		{"501 Unicode", strings.Repeat("é", 501), "core.settings.length"},
		{"trimmed Unicode bound", "\u2003 " + strings.Repeat("é", 500) + "\t\n", ""},
		{"wrong type", 42, "core.settings.type_mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := definition.Validate(test.value)
			if test.code == "" {
				if err != nil {
					t.Fatalf("valid role policy was rejected: %v", err)
				}
				return
			}
			if !errs.Is(err, test.code) || errs.KindOf(err) != errs.Invalid {
				t.Fatalf("invalid role policy = %v, want Invalid %s", err, test.code)
			}
		})
	}
}
