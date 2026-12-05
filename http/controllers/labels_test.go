package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	contractshttp "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/usecases"
)

type accessHTTPContext = contractshttp.Context

type accessLabelContext struct {
	accessHTTPContext
	values context.Context
}

func (c accessLabelContext) Context() context.Context { return c.values }
func (c accessLabelContext) Value(key any) any        { return c.values.Value(key) }

type accessLabelTranslator map[string]string

func (t accessLabelTranslator) Lookup(_ context.Context, key string, _ map[string]any) (string, bool) {
	value, ok := t[strings.TrimPrefix(key, "access.")]
	value = strings.ReplaceAll(value, "{tenantLabel}", "Team")
	value = strings.ReplaceAll(value, "{tenantLabelPlural}", "Teams")
	return value, ok
}
func (t accessLabelTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	if value, ok := t.Lookup(ctx, key, params); ok {
		return value
	}
	return key
}
func (accessLabelTranslator) Messages(context.Context, ...string) map[string]string { return nil }

func accessLabelFixture(t *testing.T) (contractshttp.Context, domain.Role, domain.Permission) {
	t.Helper()
	raw, err := os.ReadFile("../../resources/lang/en.json")
	if err != nil {
		t.Fatal(err)
	}
	var translations accessLabelTranslator
	if err := json.Unmarshal(raw, &translations); err != nil {
		t.Fatal(err)
	}
	app := fakes.App(t)
	app.Instance(corecontracts.TranslatorBinding, translations)
	modules := []module.Module{module.New([]byte(fmt.Sprintf(`{"schema":2,"key":"core","package":%q,"version":%q,"core":%q,"title":"Core","summary":"Access label fixture"}`, manifest.CorePackage, module.CoreVersion, "^"+module.CoreVersion)))}
	for _, key := range []string{"tenancy"} {
		modules = append(modules, module.New([]byte(fmt.Sprintf(`{"schema":2,"key":%q,"package":"example.test/fixture","version":"0.0.0","core":%q,"title":"Fixture","summary":"Access label fixture"}`, key, "^"+module.CoreVersion))))
	}
	registry := module.NewRegistry(modules...)
	module.Bind(app, registry)
	registry.Providers(app.MakeConfig())
	permission := domain.Permission{Name: "tenancy.profile.view", Module: "tenancy", Description: "View the current tenant's profile"}
	permission.ID = 17
	coresecurity.Declarations.Add(module.For(app, "tenancy"), coresecurity.Permission{Name: permission.Name, Label: permission.Description})
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	role := domain.Role{Name: "owner", DisplayName: "Tenant owner", Description: "Explicit administration permissions for this tenant", Permissions: []domain.Permission{permission}}
	role.ID = 7
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() {
		foundation.App = previous
	})
	ctx := scope.WithTenant(context.Background(), 1)
	return accessLabelContext{values: ctx}, role, permission
}

func TestAccessDisplaysKnownDefaultsWithoutChangingDomainValues(t *testing.T) {
	ctx, role, permission := accessLabelFixture(t)
	grantable := usecases.Grantable{
		Roles:       []usecases.GrantableRole{{Role: role, Allowed: true}},
		Permissions: []usecases.GrantablePermission{{Permission: permission, Allowed: true}},
	}
	roles, options := accessOptions(ctx, grantable, map[string]bool{"7": true}, nil)
	if len(roles) != 1 || roles[0].Name != "Team owner" || roles[0].Slug != "owner" || roles[0].Description != "Administration permissions for your Team" {
		t.Fatalf("role chooser does not use display labels: %#v", roles)
	}
	if len(options) != 1 || options[0].Permissions[0].Description != "View the profile of your Team" || !reflect.DeepEqual(options[0].Permissions[0].Inherited, []string{"Team owner"}) {
		t.Fatalf("permission chooser does not use display labels: %#v", options)
	}
	grouped := groupPermissions(ctx, []domain.Permission{permission})
	if len(grouped) != 1 || grouped[0].Permissions[0].Description != "View the profile of your Team" || grouped[0].Permissions[0].Name != permission.Name {
		t.Fatalf("account and role permission groups do not use display labels: %#v", grouped)
	}
	rows := permissionRows(ctx, []contracts.PermissionSummary{{Permission: permission, Roles: []domain.Role{role}}}, "Team", "", "", "name")
	if len(rows) != 1 || rows[0].Description != "View the profile of your Team" || !reflect.DeepEqual(rows[0].Roles, []string{"Team owner"}) {
		t.Fatalf("permission directory cannot find its displayed text: %#v", rows)
	}
	if grantable.Roles[0].DisplayName != "Tenant owner" || grantable.Roles[0].Description != "Explicit administration permissions for this tenant" || grantable.Permissions[0].Description != "View the current tenant's profile" {
		t.Fatalf("presentation modified stored domain values: %#v", grantable)
	}
}

func TestAccessDisplaysCustomPermissionTextVerbatim(t *testing.T) {
	ctx, _, permission := accessLabelFixture(t)
	for _, stored := range []string{"custom tenant permission", "  custom tenant permission  ", ""} {
		permission.Description = stored
		grouped := groupPermissions(ctx, []domain.Permission{permission})
		if got := grouped[0].Permissions[0].Description; got != stored {
			t.Fatalf("custom permission text changed: %q", got)
		}
		rows := permissionRows(ctx, []contracts.PermissionSummary{{Permission: permission}}, "", "", "", "name")
		if len(rows) != 1 || rows[0].Description != stored {
			t.Fatalf("custom permission directory text changed: %#v", rows)
		}
	}
}

func TestAccessRoleSearchMatchesDisplayLabelsWithoutChangingRoles(t *testing.T) {
	ctx, owner, _ := accessLabelFixture(t)
	custom := domain.Role{Name: "custom", DisplayName: "  custom tenant role  ", Description: ""}
	all := []contracts.RoleSummary{{Role: owner}, {Role: custom}}
	for _, search := range []string{"Team", "administration permissions for your Team"} {
		roles := filterRoles(ctx, all, roleFilters{search: search})
		if len(roles) != 1 || !reflect.DeepEqual(roles[0].Role, owner) {
			t.Fatalf("search %q returned %#v; expected unmodified owner", search, roles)
		}
	}
	if got := roleDisplayName(ctx, custom.DisplayName, custom.Name); got != custom.DisplayName {
		t.Fatalf("custom role display text changed: %q", got)
	}
}

func TestRoleFormKeepsDefaultLabelsAfterFlashedPermissionErrors(t *testing.T) {
	ctx, owner, _ := accessLabelFixture(t)
	for _, tc := range []struct{ display, description, displayLabel, descriptionLabel string }{
		{owner.DisplayName, owner.Description, "Team owner", "Administration permissions for your Team"},
		{"Our lead", owner.Description, "", "Administration permissions for your Team"},
		{owner.DisplayName, "custom description", "Team owner", ""},
		{"", "", "", ""},
	} {
		// Both parser validation and rejected grant updates flash every field.
		old := roleOld(usecases.RoleInput{Name: owner.Name, DisplayName: tc.display, Description: tc.description, PermissionIDs: []uint{99}})
		form := &props.RoleFormData{
			Name:        oldValue(old, "name", owner.Name),
			DisplayName: oldValue(old, "display_name", owner.DisplayName),
			Description: oldValue(old, "description", owner.Description),
		}
		roleFormDisplayLabels(ctx, &owner, form)
		if form.DisplayNameLabel != tc.displayLabel || form.DescriptionLabel != tc.descriptionLabel {
			t.Errorf("flashed fields %q/%q lost default labels: %#v", tc.display, tc.description, form)
		}
		if form.Name != owner.Name || form.DisplayName != tc.display || form.Description != tc.description {
			t.Fatalf("display labels changed submitted form values: %#v", form)
		}
	}
	// A reader's edit to a custom stored role is not a built-in default.
	custom := owner
	custom.DisplayName, custom.Description = "custom title", "custom description"
	form := &props.RoleFormData{Name: owner.Name, DisplayName: owner.DisplayName, Description: owner.Description}
	roleFormDisplayLabels(ctx, &custom, form)
	if form.DisplayNameLabel != "" || form.DescriptionLabel != "" {
		t.Fatalf("custom stored role received built-in default labels: %#v", form)
	}
}
