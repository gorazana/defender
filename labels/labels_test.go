package labels

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/testing/fakes"
)

type labelContextKey struct{}
type labelContext struct{ locale, singular, plural string }
type testTranslator struct{ messages map[string]map[string]string }

func (t testTranslator) Lookup(ctx context.Context, key string, _ map[string]any) (string, bool) {
	settings := ctx.Value(labelContextKey{}).(labelContext)
	text, ok := t.messages[settings.locale][strings.TrimPrefix(key, "access.")]
	text = strings.ReplaceAll(text, "{tenantLabel}", settings.singular)
	text = strings.ReplaceAll(text, "{tenantLabelPlural}", settings.plural)
	return text, ok
}
func (t testTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	text, ok := t.Lookup(ctx, key, params)
	if !ok {
		return key
	}
	return text
}
func (testTranslator) Messages(context.Context, ...string) map[string]string { return nil }

func labelFixture(t *testing.T) {
	t.Helper()
	translator := testTranslator{messages: map[string]map[string]string{}}
	for _, locale := range []string{"en", "fr"} {
		raw, err := os.ReadFile("../resources/lang/" + locale + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var values map[string]string
		if err := json.Unmarshal(raw, &values); err != nil {
			t.Fatal(err)
		}
		translator.messages[locale] = values
	}
	app := fakes.App(t)
	app.Instance(corecontracts.TranslatorBinding, translator)
	modules := []module.Module{module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Permission label fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))}
	for _, key := range []string{"tenancy", "backup", "directory"} {
		modules = append(modules, module.New([]byte(fmt.Sprintf(`{"schema":2,"key":%q,"package":"example.test/fixture","version":"0.0.0","core":%q,"title":"Fixture","summary":"Permission label fixture"}`, key, "^"+module.CoreVersion))))
	}
	registry := module.NewRegistry(modules...)
	module.Bind(app, registry)
	registry.Providers(app.MakeConfig())
	coresecurity.Declarations.Add(module.For(app, "tenancy"), coresecurity.Permission{Name: "tenancy.tenants.view", Label: "View and manage the tenant directory"})
	coresecurity.Declarations.Add(module.For(app, "backup"), coresecurity.Permission{Name: "backup.platform_backups.manage", Label: "Manage platform tenant backups"})
	coresecurity.Declarations.Add(module.For(app, "directory"), coresecurity.Permission{Name: "directory.organisations.manage", Label: "Manage organisations"})
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
}

func readerContext(locale, singular, plural string, tenant bool) context.Context {
	ctx := context.WithValue(context.Background(), labelContextKey{}, labelContext{locale, singular, plural})
	if tenant {
		ctx = scope.WithTenant(ctx, 7)
	}
	return ctx
}

func TestPermissionDescriptionsTranslateOnlyExactRegisteredDefaults(t *testing.T) {
	labelFixture(t)
	for _, tc := range []struct{ name, owner, stored, want string }{
		{"tenancy.tenants.view", "tenancy", "View and manage the tenant directory", "View and manage Teams"},
		{"backup.platform_backups.manage", "backup", "Manage platform tenant backups", "Manage backups for Teams"},
		{"tenancy.tenants.view", "tenancy", "  our custom tenant wording  ", "  our custom tenant wording  "},
		{"tenancy.tenants.view", "tenancy", "view and manage the tenant directory", "view and manage the tenant directory"},
		{"tenancy.tenants.view", "tenancy", "", ""},
		{"tenancy.tenants.view", "different_owner", "View and manage the tenant directory", "View and manage the tenant directory"},
		{"unknown.records.view", "unknown", "custom {tenantLabel} wording", "custom {tenantLabel} wording"},
		{"directory.organisations.manage", "directory", "Manage organisations", "Manage organisations"},
	} {
		got := PermissionDescription(readerContext("en", "Team", "Teams", false), tc.name, tc.owner, tc.stored)
		if got != tc.want {
			t.Errorf("%s description %q = %q; want %q", tc.name, tc.stored, got, tc.want)
		}
	}
}

func TestDefaultLabelsUseEachRequestsLanguageAndProductNames(t *testing.T) {
	labelFixture(t)
	for _, tc := range []struct{ locale, singular, plural, permission, owner, description string }{
		{"en", "Team", "Teams", "View and manage Teams", "Team owner", "Administration permissions for your Team"},
		{"fr", "Équipe", "Équipes", "Consulter et gérer les Équipes", "Responsable de votre Équipe", "Autorisations d’administration de votre Équipe"},
		{"en", "Branch", "Branches", "View and manage Branches", "Branch owner", "Administration permissions for your Branch"},
	} {
		ctx := readerContext(tc.locale, tc.singular, tc.plural, true)
		if got := PermissionDescription(ctx, "tenancy.tenants.view", "tenancy", "View and manage the tenant directory"); got != tc.permission {
			t.Errorf("permission label = %q; want %q", got, tc.permission)
		}
		if got := RoleName(ctx, "owner", "Tenant owner"); got != tc.owner {
			t.Errorf("owner label = %q; want %q", got, tc.owner)
		}
		if got := RoleDescription(ctx, "owner", "Explicit administration permissions for this tenant"); got != tc.description {
			t.Errorf("owner description = %q; want %q", got, tc.description)
		}
	}
}

func TestOwnerLabelsPreserveCustomEmptyAndUnrelatedRoleText(t *testing.T) {
	labelFixture(t)
	for _, tc := range []struct{ name, stored string }{
		{"owner", "  CUSTOM Tenant owner  "}, {"owner", ""}, {"other", "Tenant owner"},
	} {
		if got := RoleName(readerContext("en", "Team", "Teams", true), tc.name, tc.stored); got != tc.stored {
			t.Errorf("custom role name changed: %q -> %q", tc.stored, got)
		}
	}
	for _, stored := range []string{"", "  our tenant administration rules  ", "Explicit administration permissions for this tenant "} {
		if got := RoleDescription(readerContext("fr", "Équipe", "Équipes", true), "owner", stored); got != stored {
			t.Errorf("custom role description changed: %q -> %q", stored, got)
		}
	}
	if got := RoleName(readerContext("en", "Team", "Teams", false), "owner", "Tenant owner"); got != "Tenant owner" {
		t.Errorf("a platform role was mistaken for the built-in tenant owner: %q", got)
	}
}
