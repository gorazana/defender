package providers

import (
	"bytes"
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"

	frameworkaccess "github.com/goravel/framework/auth/access"
	contractsaccess "github.com/goravel/framework/contracts/auth/access"

	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/ui"
)

func TestHelpItemsPreserveContentAndOwnedDestinations(t *testing.T) {
	f := newHelpFixture(t)
	items := ui.Help.All(f.registry)
	want := []struct {
		key, title, route, path, permission, article string
		anyActor                                     bool
	}{
		{"access.invite", "access.help_invite_title", "access.users.index", "/admin/users", "access.users.view", "invite", false},
		{"access.mfa", "access.help_mfa_title", "auth.account", "/account", "", "mfa", true},
		{"access.profile", "access.help_profile_title", "auth.account", "/account", "", "profile", true},
	}
	if len(items) != len(want) {
		t.Fatalf("Help items = %+v", items)
	}
	routes, err := corehttp.ClientRoutes(f.app)
	if err != nil {
		t.Fatal(err)
	}
	for i, expected := range want {
		t.Run(expected.key, func(t *testing.T) {
			item := items[i]
			if item.Key != expected.key || item.Title != expected.title || item.Route != expected.route {
				t.Fatalf("content declaration = %+v", item)
			}
			named, ok := routes[item.Route]
			if !ok || named.Owner != "access" || named.Method != "GET" || named.Path != expected.path {
				t.Fatalf("Help destination = %+v, found=%v", named, ok)
			}
			rule, ok := pipeline.RouteRules.Get(f.registry, named.Method+" "+named.Path)
			if !ok || rule.Public || rule.Permission != expected.permission || rule.AnyActor != expected.anyActor {
				t.Fatalf("Help admission = %+v, found=%v", rule, ok)
			}
			for _, locale := range []string{"en", "fr"} {
				body, err := fs.ReadFile(item.Body, locale+".md")
				if err != nil {
					t.Fatal(err)
				}
				original, err := fs.ReadFile(helpArticles, "help_articles/"+expected.article+"/"+locale+".md")
				if err != nil || len(body) == 0 || !bytes.Equal(body, original) {
					t.Fatalf("%s article was changed or crossed: %v", locale, err)
				}
			}
		})
	}
}

func TestHelpVisibilityUsesCurrentRoutePermission(t *testing.T) {
	for _, test := range []struct {
		name       string
		grants     map[string]bool
		tenant     scope.TenantID
		actor      uint
		beforeDeny bool
		want       []string
	}{
		{name: "own account without administrative grants", tenant: 7, actor: 31, want: []string{"access.mfa", "access.profile"}},
		{name: "users page grant", grants: map[string]bool{"access.users.view": true}, tenant: 7, actor: 31, want: []string{"access.invite", "access.mfa", "access.profile"}},
		{name: "former write grants do not open the page", grants: map[string]bool{"access.users.create": true, "access.users.invite": true}, tenant: 7, actor: 31, want: []string{"access.mfa", "access.profile"}},
		{name: "Gate Before remains authoritative", grants: map[string]bool{"access.users.view": true}, tenant: 7, actor: 31, beforeDeny: true, want: []string{"access.mfa", "access.profile"}},
		{name: "another tenant has no grant", grants: map[string]bool{"access.users.view": true}, tenant: 8, actor: 31, want: []string{"access.mfa", "access.profile"}},
		{name: "another actor has no grant", grants: map[string]bool{"access.users.view": true}, tenant: 7, actor: 32, want: []string{"access.mfa", "access.profile"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newHelpFixture(t)
			controller := f.controller(t, helpGrants{7: {31: test.grants}}, func(_ context.Context, ability string, _ map[string]any) contractsaccess.Response {
				if test.beforeDeny && ability == "access.users.view" {
					return frameworkaccess.NewDenyResponse("Additional verification is required.")
				}
				return nil
			})
			got := requestHelp(controller, helpContextFor(t, test.tenant, test.actor)).keys(t)
			if !slices.Equal(got, test.want) {
				t.Fatalf("visible Help = %v, want %v", got, test.want)
			}
		})
	}
}

func TestHelpUsesItsApplicationAndRechecksRevocation(t *testing.T) {
	first, second := newHelpFixture(t), newHelpFixture(t)
	grants := helpGrants{7: {31: {"access.users.view": true}}}
	firstController := first.controller(t, grants, nil)
	secondController := second.controller(t, helpGrants{}, nil)
	ctx := helpContextFor(t, 7, 31)
	if got := requestHelp(firstController, ctx).keys(t); !slices.Equal(got, []string{"access.invite", "access.mfa", "access.profile"}) {
		t.Fatalf("first application used another application's Gate: %v", got)
	}
	if got := requestHelp(secondController, ctx).keys(t); !slices.Equal(got, []string{"access.mfa", "access.profile"}) {
		t.Fatalf("administrative content leaked to another application: %v", got)
	}
	delete(grants[7][31], "access.users.view")
	if got := requestHelp(firstController, ctx).keys(t); !slices.Equal(got, []string{"access.mfa", "access.profile"}) {
		t.Fatalf("revoked page permission exposed Help: %v", got)
	}
	first.app.Instance("core.modules", "invalid")
	first.app.Fresh("core.modules")
	response := requestHelp(firstController, ctx)
	if response.status != 503 || strings.Contains(string(response.body), "items") || strings.Contains(string(response.body), "access.") {
		t.Fatalf("invalid owning registry exposed content or adopted another app: %d %s", response.status, response.body)
	}
}

func TestHelpRejectsAnAnonymousRequest(t *testing.T) {
	f := newHelpFixture(t)
	response := requestHelp(f.controller(t, helpGrants{}, nil), helpContextFor(t, 7, 0))
	if response.status != 401 || strings.Contains(string(response.body), "items") {
		t.Fatalf("anonymous request exposed Help: %d %s", response.status, response.body)
	}
}
