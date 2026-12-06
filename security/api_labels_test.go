package security_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	coresecurity "github.com/gorazana/core/contracts/security"

	"github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/security"
)

type apiLabelSettingsKey struct{}
type apiLabelSettings struct{ locale, label string }
type apiLabelTranslator map[string]map[string]string

func (t apiLabelTranslator) Lookup(ctx context.Context, key string, _ map[string]any) (string, bool) {
	settings := ctx.Value(apiLabelSettingsKey{}).(apiLabelSettings)
	value, ok := t[settings.locale][strings.TrimPrefix(key, "access.")]
	return strings.ReplaceAll(value, "{tenantLabel}", settings.label), ok
}
func (t apiLabelTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	if value, ok := t.Lookup(ctx, key, params); ok {
		return value
	}
	return key
}
func (apiLabelTranslator) Messages(context.Context, ...string) map[string]string { return nil }

func TestAPICatalogueDisplaysRegisteredDefaultsAndPreservesCustomText(t *testing.T) {
	translations := apiLabelTranslator{}
	for _, locale := range []string{"en", "fr"} {
		raw, err := os.ReadFile("../resources/lang/" + locale + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var values map[string]string
		if err := json.Unmarshal(raw, &values); err != nil {
			t.Fatal(err)
		}
		translations[locale] = values
	}
	app := fakes.App(t)
	app.Instance(corecontracts.TranslatorBinding, translations)
	modules := []module.Module{module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"API label fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))}
	for _, key := range []string{"api"} {
		modules = append(modules, module.New([]byte(fmt.Sprintf(`{"schema":2,"key":%q,"package":"example.test/fixture","version":"0.0.0","core":%q,"title":"Fixture","summary":"API label fixture"}`, key, "^"+module.CoreVersion))))
	}
	registry := module.NewRegistry(modules...)
	module.Bind(app, registry)
	registry.Providers(app.MakeConfig())
	coresecurity.Declarations.Add(module.For(app, "api"),
		coresecurity.Permission{Name: "api.tokens.manage", Label: "Manage tenant API tokens"},
		coresecurity.Permission{Name: "api.service_accounts.manage", Label: "Manage tenant service accounts"},
	)
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
	for _, tc := range []struct{ locale, label, want string }{
		{"en", "Studio", "Manage API tokens for your Studio"},
		{"fr", "Équipe", "Gérer les jetons API de votre Équipe"},
	} {
		for _, custom := range []string{"custom tenant automation policy", "  custom tenant automation policy  ", ""} {
			user := &domain.User{Status: domain.StatusActive, Permissions: []domain.Permission{
				{Name: "api.tokens.manage", Module: "api", Description: "Manage tenant API tokens"},
				{Name: "api.service_accounts.manage", Module: "api", Description: custom},
			}}
			user.ID = 7
			before := append([]domain.Permission(nil), user.Permissions...)
			adapter := security.APIGrantCatalogue{Directory: func(context.Context) (contracts.UserDirectory, error) {
				return apiDirectory{user: user}, nil
			}}
			ctx := context.WithValue(context.Background(), apiLabelSettingsKey{}, apiLabelSettings{tc.locale, tc.label})
			ctx = scope.WithTenant(ctx, 1)
			grants, err := adapter.Available(ctx, user.ID)
			want := []coresecurity.Permission{
				{Name: "api.service_accounts.manage", Label: custom},
				{Name: "api.tokens.manage", Label: tc.want},
			}
			if err != nil || !reflect.DeepEqual(grants, want) {
				t.Fatalf("%s catalogue = %#v, %v; want %#v", tc.locale, grants, err, want)
			}
			if !reflect.DeepEqual(user.Permissions, before) {
				t.Fatal("display labels changed the user's stored permissions")
			}
		}
	}
}
