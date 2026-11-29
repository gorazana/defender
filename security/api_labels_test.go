package security_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	foundationcontract "github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/module"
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

type apiLabelApp struct {
	foundationcontract.Application
	translator apiLabelTranslator
}

func (a apiLabelApp) Make(key any) (any, error) {
	if key == corecontracts.TranslatorBinding {
		return a.translator, nil
	}
	return nil, errors.New("unexpected service resolution")
}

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
	previous := foundation.App
	foundation.App = apiLabelApp{translator: translations}
	module.Reset("core", "api")
	module.TenantPermissions("api",
		corecontracts.PermissionDefinition{Name: "api.tokens.manage", Module: "api", Description: "Manage tenant API tokens"},
		corecontracts.PermissionDefinition{Name: "api.service_accounts.manage", Module: "api", Description: "Manage tenant service accounts"},
	)
	t.Cleanup(func() {
		foundation.App = previous
		module.Reset("core")
	})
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
			ctx = corecontracts.WithTenantScope(ctx, corecontracts.TenantScope{TenantID: 1, Connection: "synthetic"})
			grants, err := adapter.Available(ctx, user.ID)
			want := []corecontracts.PermissionDefinition{
				{Name: "api.service_accounts.manage", Module: "api", Description: custom},
				{Name: "api.tokens.manage", Module: "api", Description: tc.want},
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
