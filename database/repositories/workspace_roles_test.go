package repositories

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goravel/framework/foundation"
	foundationmock "github.com/goravel/framework/mocks/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"
)

type workspaceRoleLocaleKey struct{}
type workspaceRoleLocale struct{ language, singular, plural string }
type workspaceRoleTranslator map[string]map[string]string

func (t workspaceRoleTranslator) Lookup(ctx context.Context, key string, _ map[string]any) (string, bool) {
	locale := ctx.Value(workspaceRoleLocaleKey{}).(workspaceRoleLocale)
	text, ok := t[locale.language][strings.TrimPrefix(key, "access.")]
	return strings.NewReplacer("{tenantLabel}", locale.singular, "{tenantLabelPlural}", locale.plural).Replace(text), ok
}

func (t workspaceRoleTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	text, ok := t.Lookup(ctx, key, params)
	if !ok {
		return key
	}
	return text
}

func (workspaceRoleTranslator) Messages(context.Context, ...string) map[string]string { return nil }

func TestWorkspaceActorRoleLabelsUseTrustedDefaultsAndPreserveStoredValues(t *testing.T) {
	p, first, second := landlordTestDB(t)
	translations := workspaceRoleTranslator{}
	for _, locale := range []string{"en", "fr"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "resources", "lang", locale+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var catalogue map[string]string
		if err := json.Unmarshal(data, &catalogue); err != nil {
			t.Fatal(err)
		}
		translations[locale] = catalogue
	}
	foundation.App.(*foundationmock.Application).EXPECT().Make(corecontracts.TranslatorBinding).Return(translations, nil).Maybe()

	// Exercise the actual shell adapter and its trusted realm selection. The
	// same IDs exist in both tenant stores and in the landlord store.
	for _, tenant := range []uint{1, 2} {
		p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,status) VALUES(?,7,'Tenant owner account','person@example.test','synthetic','active')`, tenant)
		p.exec(t, `INSERT INTO member_roles(tenant_id,id,name,display_name,description) VALUES(?,9,'owner','Tenant owner','Unchanged raw description')`, tenant)
		p.exec(t, `INSERT INTO member_role_user(tenant_id,role_id,user_id) VALUES(?,9,7)`, tenant)
	}
	p.exec(t, `INSERT INTO users(id,name,email,password,status) VALUES(7,'Platform account','person@example.test','synthetic','active')`)
	p.exec(t, `INSERT INTO roles(id,name,display_name,description) VALUES(9,'owner','Tenant owner','Unchanged raw description')`)
	p.exec(t, `INSERT INTO role_user(role_id,user_id) VALUES(9,7)`)

	actors := NewWorkspaceActors(NewUsers())
	for _, tc := range []struct {
		name               string
		base               context.Context
		locale             workspaceRoleLocale
		role, stored, want string
	}{
		{"tenant English", first, workspaceRoleLocale{"en", "Team", "Teams"}, "owner", "Tenant owner", "Team owner"},
		{"tenant French", first, workspaceRoleLocale{"fr", "Équipe", "Équipes"}, "owner", "Tenant owner", "Responsable de votre Équipe"},
		{"next request vocabulary", first, workspaceRoleLocale{"en", "Branch", "Branches"}, "owner", "Tenant owner", "Branch owner"},
		{"second tenant", second, workspaceRoleLocale{"en", "Group", "Groups"}, "owner", "Tenant owner", "Group owner"},
		{"custom owner", first, workspaceRoleLocale{"en", "Team", "Teams"}, "owner", "  Custom Tenant owner  ", "  Custom Tenant owner  "},
		{"custom placeholder", first, workspaceRoleLocale{"en", "Team", "Teams"}, "owner", "Our {tenantLabel} owner", "Our {tenantLabel} owner"},
		{"empty title keeps machine fallback", first, workspaceRoleLocale{"en", "Team", "Teams"}, "owner", "", "owner"},
		{"unrelated role with matching title", first, workspaceRoleLocale{"en", "Team", "Teams"}, "other", "Tenant owner", "Tenant owner"},
		{"platform keeps its raw title", context.Background(), workspaceRoleLocale{"en", "Team", "Teams"}, "owner", "Tenant owner", "Tenant owner"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(tc.base, workspaceRoleLocaleKey{}, tc.locale)
			if tenant := scope.From(ctx).Tenant; tenant != 0 {
				p.exec(t, `UPDATE member_roles SET name=?,display_name=? WHERE tenant_id=? AND id=9`, tc.role, tc.stored, tenant)
			} else {
				p.exec(t, `UPDATE roles SET name=?,display_name=? WHERE id=9`, tc.role, tc.stored)
			}
			users, err := workspaceUsers(ctx, NewUsers())
			if err != nil {
				t.Fatal(err)
			}
			before, err := users.Get(ctx, 7)
			if err != nil {
				t.Fatal(err)
			}
			actor, err := actors.Find(ctx, 7)
			if err != nil {
				t.Fatal(err)
			}
			if actor == nil || !reflect.DeepEqual(actor.Roles, []string{tc.want}) {
				t.Fatalf("shell actor = %+v; want role label %q", actor, tc.want)
			}
			if actor.Name != before.Name || actor.Email != before.Email || actor.ID != before.ID {
				t.Fatalf("account identity changed: %+v", actor)
			}
			byEmail, err := actors.FindByEmail(ctx, "person@example.test")
			if err != nil || !reflect.DeepEqual(byEmail, actor) {
				t.Fatalf("email projection = %+v, %v; want %+v", byEmail, err, actor)
			}
			after, err := users.Get(ctx, 7)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) || len(after.Roles) != 1 || after.Roles[0].Name != tc.role || after.Roles[0].DisplayName != tc.stored {
				t.Fatalf("presentation changed the raw account/role records: before=%+v after=%+v", before, after)
			}
		})
	}
}
