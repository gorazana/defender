package routeurls_test

import (
	"path/filepath"
	"testing"

	accessfixture "app/tests/packages/access/feature/fixture"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/database/entities"
)

func TestAccessRouteURLsAndCrossOwnerProps(t *testing.T) {
	dir := t.TempDir()
	config := facades.Config()
	for key, value := range map[string]any{
		"TENANT_LANDLORD_DOMAINS": "localhost",
		"labels.product":          "", "database.default": "sqlite",
		"database.connections.sqlite.database": filepath.Join(dir, "routes.sqlite"),
		"session.default":                      "file",
		"session.files":                        filepath.Join(dir, "sessions"),
		"session.gc_interval":                  -1,
		"hashing.bcrypt.rounds":                4,
		"AUTH_SEED_EMAIL":                      "route-owner@example.test",
		"AUTH_SEED_PASSWORD":                   "Synthetic-route-password-418!",
		"AUTH_SEED_NAME":                       "Route owner",
	} {
		previous := config.Get(key)
		config.Add(key, value)
		t.Cleanup(func() { config.Add(key, previous) })
	}
	app := accessfixture.Boot(t)
	for _, command := range []string{"migrate", "db:seed"} {
		if err := app.MakeArtisan().Call(command); err != nil {
			t.Fatal(command, err)
		}
	}
	client := featuretest.New(t, app.MakeRoute(), "localhost")
	urls := client.Page(module.URL("access.login.show", nil)).Props["urls"].(map[string]any)
	for _, test := range []struct{ role, name, method, path string }{
		{"auth.login", "access.login.show", "get", "/login"},
		{"auth.logout", "access.logout.store", "post", "/logout"},
		{"auth.account", "access.account.show", "get", "/account"},
		{"auth.password_change", "access.password_change.show", "get", "/password/change"},
		{"auth.password_update", "access.account_password.update", "post", "/account/password"},
	} {
		row, ok := urls[test.role].(map[string]any)
		if !ok || row["name"] != test.name || row["method"] != test.method || row["path"] != test.path {
			t.Fatalf("client route %s = %#v", test.role, urls[test.role])
		}
	}
	client.Login("route-owner@example.test", "Synthetic-route-password-418!")
	account := client.Page(module.URL("access.account.show", nil))
	if account.Props["can_view_dashboard"] != true || account.Props["dashboard_url"] != module.URL("core.workspace.home", nil) {
		t.Fatalf("account workspace link = %v, authorized = %v", account.Props["dashboard_url"], account.Props["can_view_dashboard"])
	}
	actor := account.Props["shell"].(map[string]any)["actor"].(map[string]any)
	if account.Props["avatar_url"] != nil || actor["avatarUrl"] != nil {
		t.Fatal("empty avatar version produced a URL", account.Props["avatar_url"], actor["avatarUrl"])
	}
	var user entities.User
	if err := app.MakeOrm().Query().Where("email = ?", "route-owner@example.test").FirstOrFail(&user); err != nil {
		t.Fatal(err)
	}
	result, err := app.MakeOrm().Query().Table("users").Where("id = ?", user.ID).Update("avatar_version", "synthetic-version")
	if err != nil {
		t.Fatal(err)
	}
	if result.RowsAffected != 1 {
		t.Fatalf("avatar fixture updated %d accounts", result.RowsAffected)
	}
	account = client.Page(module.URL("access.account.show", nil))
	actor = account.Props["shell"].(map[string]any)["actor"].(map[string]any)
	avatarURL := module.URL("access.account_avatar.show", module.Params{"version": "synthetic-version"})
	if account.Props["avatar_url"] != avatarURL || actor["avatarUrl"] != avatarURL {
		t.Fatal("account and shell avatar URLs do not use the registered route", account.Props["avatar_url"], actor["avatarUrl"])
	}
	users := client.Page(module.URL("access.users.index", nil))
	// The invitation help article is the Help module's; without it there
	// is no link.
	wantHelp := any(nil)
	if _, registered := module.Current().NamedRoute("help.article_page"); registered {
		wantHelp = module.URL("help.article_page", module.Params{"article": "access.invite"})
	}
	if users.Props["inviteHelpUrl"] != wantHelp {
		t.Fatalf("users invitation help link = %v", users.Props["inviteHelpUrl"])
	}
}
