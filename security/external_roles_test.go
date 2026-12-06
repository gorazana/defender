package security

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/gorazana/defender/contracts"

	foundationcontract "github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/domain"
)

type externalRoleLanguageKey struct{}
type externalRoleLanguage struct{ locale, label string }
type externalRoleTranslator map[string]map[string]string

func (t externalRoleTranslator) Lookup(ctx context.Context, key string, _ map[string]any) (string, bool) {
	settings := ctx.Value(externalRoleLanguageKey{}).(externalRoleLanguage)
	value, ok := t[settings.locale][strings.TrimPrefix(key, "access.")]
	return strings.ReplaceAll(value, "{tenantLabel}", settings.label), ok
}
func (t externalRoleTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	if value, ok := t.Lookup(ctx, key, params); ok {
		return value
	}
	return key
}
func (externalRoleTranslator) Messages(context.Context, ...string) map[string]string { return nil }

type externalRoleLabelApp struct {
	foundationcontract.Application
	translator externalRoleTranslator
}

func (a externalRoleLabelApp) Make(key any) (any, error) {
	if key == corecontracts.TranslatorBinding {
		return a.translator, nil
	}
	return nil, errors.New("unexpected service resolution")
}

func TestExternalRoleLabelsPreserveIDsAndRawRecords(t *testing.T) {
	translations := externalRoleTranslator{}
	for _, locale := range []string{"en", "fr"} {
		raw, err := os.ReadFile("../resources/lang/" + locale + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var catalogue map[string]string
		if err := json.Unmarshal(raw, &catalogue); err != nil {
			t.Fatal(err)
		}
		translations[locale] = catalogue
	}
	previous := foundation.App
	foundation.App = externalRoleLabelApp{translator: translations}
	t.Cleanup(func() { foundation.App = previous })

	for _, tc := range []struct {
		name, locale, label string
		tenant              bool
		machine, stored     string
		want                string
	}{
		{"English owner", "en", "Team", true, "owner", "Tenant owner", "Team owner"},
		{"French owner", "fr", "Équipe", true, "owner", "Tenant owner", "Responsable de votre Équipe"},
		{"next request vocabulary", "en", "Branch", true, "owner", "Tenant owner", "Branch owner"},
		{"custom owner", "en", "Team", true, "owner", "  Tenant owner (custom)  ", "  Tenant owner (custom)  "},
		{"custom placeholder", "en", "Team", true, "owner", "Our {tenantLabel} owner", "Our {tenantLabel} owner"},
		{"empty display stays empty", "en", "Team", true, "owner", "", ""},
		{"matching title on another role", "en", "Team", true, "other", "Tenant owner", "Tenant owner"},
		{"platform label stays raw", "en", "Team", false, "owner", "Tenant owner", "Tenant owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), externalRoleLanguageKey{}, externalRoleLanguage{tc.locale, tc.label})
			if tc.tenant {
				ctx = scope.WithTenant(ctx, 7)
			}
			roles := []domain.Role{{Base: coredomain.Base{ID: 9}, Name: tc.machine, DisplayName: tc.stored,
				Description: "Unchanged raw description", Permissions: []domain.Permission{{Name: "access.users.view", Module: "access", Description: "View users"}}}}
			before, err := json.Marshal(roles)
			if err != nil {
				t.Fatal(err)
			}
			got := externalRoleChoices(ctx, roles)
			want := []contracts.ExternalRole{{ID: 9, Name: tc.want}}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("external role choices = %#v; want %#v", got, want)
			}
			after, err := json.Marshal(roles)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatal("display projection changed raw role values or permission metadata")
			}
		})
	}
	if choices := externalRoleChoices(context.Background(), nil); choices == nil || len(choices) != 0 {
		t.Fatalf("empty authorized selection = %#v; want nonnil empty slice", choices)
	}
}
