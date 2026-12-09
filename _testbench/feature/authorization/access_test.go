package authorization_test

import (
	"encoding/json"
	"github.com/goravel/framework/contracts/foundation"
	contractshttp "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/contracts/route"
	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/http/inertiatest"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/workspace"
	"github.com/gorazana/core/workspace/workspacetest"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	accessfixture "app/tests/packages/access/feature/fixture"
	"context"
	"errors"
	"fmt"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	accesscontracts "github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/database/seeders"
	accessdomain "github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/providers"
)

func TestAuthorizationSeedingRelationsAndBackendLogin(t *testing.T) {
	t.Setenv("AUTH_REGISTRATION_ENABLED", "true")
	config := facades.Config()
	for key, value := range map[string]any{"TENANT_LANDLORD_DOMAINS": "example.com", "labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(t.TempDir(), "auth.sqlite"), "session.files": t.TempDir(), "session.default": "database", "session.drivers.database.connection": "", "session.gc_interval": -1, "hashing.bcrypt.rounds": 4} {
		previous := config.Get(key)
		config.Add(key, value)
		t.Cleanup(func() { config.Add(key, previous) })
	}
	app := accessfixture.Boot(t, func(router route.Router) {
		router.Get("/_test/shared-gate", func(ctx contractshttp.Context) contractshttp.Response {
			if facades.Gate(ctx).Allows("core.home.view", nil) {
				return ctx.Response().Success().String("allowed")
			}
			return ctx.Response().String(403, "denied")
		})
		router.Get("/_test/response/{kind}", func(ctx contractshttp.Context) contractshttp.Response {
			switch ctx.Request().Route("kind") {
			case "failed":
				return corehttp.FailedResponse(ctx, 418, "")
			case "error":
				return corehttp.ErrorResponse(ctx, errors.New("sensitive-database-details"))
			default:
				return corehttp.NoContentResponse(ctx)
			}
		})
		router.Get("/_test/session-mark", func(ctx contractshttp.Context) contractshttp.Response {
			ctx.Request().Session().Put("old-private-state", "must-disappear")
			return ctx.Response().Success().String("ok")
		})
		router.Get("/_test/session-check", func(ctx contractshttp.Context) contractshttp.Response {
			return ctx.Response().Success().String("%v", ctx.Request().Session().Get("old-private-state", "empty"))
		})
	})
	accessfixture.InstallLocalisation(t, app)
	// These capabilities must resolve with Defender as the only feature module.
	for key, accepts := range map[string]func(any) bool{
		coresecurity.IdentityBinding:    func(value any) bool { _, ok := value.(coresecurity.Identity); return ok },
		coresecurity.PermissionsBinding: func(value any) bool { _, ok := value.(coresecurity.Permissions); return ok },
		coresecurity.CatalogueBinding:   func(value any) bool { _, ok := value.(coresecurity.Catalogue); return ok },
		coresecurity.AccountsBinding:    func(value any) bool { _, ok := value.(coresecurity.Accounts); return ok },
	} {
		value, err := app.Make(key)
		if err != nil || !accepts(value) {
			t.Fatalf("security contract %s = %T, %v", key, value, err)
		}
	}
	// The starter reserves no launcher placeholders; reserve neutral ones so
	// the placeholder page and "more apps" paths stay covered.
	if registry, err := app.Make(corecontracts.WorkspaceRegistryBinding); err != nil {
		t.Fatal(err)
	} else {
		placeholders := workspacetest.Apps()
		for i := range placeholders {
			placeholders[i].Key = "fixture-" + placeholders[i].Key
		}
		if err := registry.(*workspace.Registry).Reserve(placeholders...); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.MakeArtisan().Call("migrate"); err != nil {
		t.Fatal(err)
	}
	if err := app.MakeArtisan().Call(accessfixture.InstallModulesCommand(t, app)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"AccessRoleSeeder", "AccessUserSeeder", "AccessDatabaseSeeder"} {
		if app.MakeSeeder().GetSeeder(name) == nil {
			t.Fatalf("native seeder %s is not registered", name)
		}
	}
	// Runtime controllers resolve provider-bound ports; seeders use Goravel ORM directly.
	if service, err := app.Make("access.user_repository"); err != nil || service == nil {
		t.Fatalf("auth repository contract not bound: %v", err)
	}
	firstController, err := app.Make(providers.ControllerBinding)
	if err != nil {
		t.Fatal(err)
	}
	secondController, err := app.Make(providers.ControllerBinding)
	if err != nil || firstController != secondController {
		t.Fatalf("controller was not resolved as one shared dependency graph: %v", err)
	}
	password := "Local-test-password-734!"
	for key, value := range map[string]any{"AUTH_SEED_EMAIL": "admin@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Sample administrator"} {
		previous := config.Get(key)
		config.Add(key, value)
		t.Cleanup(func() { config.Add(key, previous) })
	}
	// ADR-23 R63.1: the first-account command seeds an installation
	// operator when the application serves an installation realm (Defender
	// with Tenancy), otherwise the owner of the one tenant (Defender alone).
	accounts := accessfixture.AccountRealm(t, app)
	access := repositories.NewAuthorization()
	var admin *accessdomain.User
	var hash string
	if accounts.Served {
		config.Add("AUTH_SEED_EMAIL", "")
		config.Add("AUTH_SEED_PASSWORD", "")
		if err := (&seeders.UserSeeder{}).Run(); err != nil {
			t.Fatal(err)
		}
		initialCount, err := app.MakeOrm().Query().Model(&entities.User{}).Count()
		if err != nil || initialCount != 0 {
			t.Fatalf("unconfigured seeding created users: %d, %v", initialCount, err)
		}
		config.Add("AUTH_SEED_EMAIL", "admin@example.test")
		if err := (&seeders.UserSeeder{}).Run(); err == nil {
			t.Fatal("partial seed credentials were accepted")
		}
		config.Add("AUTH_SEED_PASSWORD", password)
		// A role created before seeding without a display name keeps its description.
		existingMember := entities.Role{Name: "member", Description: "Existing member description"}
		if err := app.MakeOrm().Query().Create(&existingMember); err != nil {
			t.Fatal(err)
		}
		// Standalone user seeding creates missing roles before associating users.
		if err := (&seeders.UserSeeder{}).Run(); err != nil {
			t.Fatalf("user seeder failed to create missing roles: %v", err)
		}
		var beforeRelations []entities.User
		if err := app.MakeOrm().Query().With("Roles").With("Permissions").Where("email = ?", "admin@example.test").Get(&beforeRelations); err != nil {
			t.Fatal(err)
		}
		if len(beforeRelations) != 1 || len(beforeRelations[0].Roles) != 1 || beforeRelations[0].Roles[0].Name != "administrator" || beforeRelations[0].Roles[0].ID == 0 || len(beforeRelations[0].Permissions) != 0 {
			t.Fatal("user seeder did not attach the persisted administrator role")
		}
		// Role seeding grants only persisted rows. It must not repair the catalogue.
		if _, err := app.MakeOrm().Query().Where("name = ?", "access.users.create").Delete(&entities.Permission{}); err != nil {
			t.Fatal(err)
		}
		if err := (&seeders.RoleSeeder{}).Run(); err != nil {
			t.Fatal(err)
		}
		if exists, err := app.MakeOrm().Query().Model(&entities.Permission{}).Where("name = ?", "access.users.create").Exists(); err != nil || exists {
			t.Fatalf("role seeder materialized a missing permission: %v, %v", exists, err)
		}
		// Catalogue repair belongs to modules:apply, which does not grant it.
		if err := app.MakeArtisan().Call("modules:apply"); err != nil {
			t.Fatal(err)
		}
		if allowed(t, repositories.NewAuthorization(), beforeRelations[0].ID, "access.users.create") {
			t.Fatal("catalogue application granted the restored permission")
		}
		if err := (&seeders.RoleSeeder{}).Run(); err != nil {
			t.Fatal(err)
		}
		total, err := app.MakeOrm().Query().Model(&entities.Permission{}).Count()
		if err != nil {
			t.Fatal(err)
		}
		var seededRoles []entities.Role
		if err := app.MakeOrm().Query().With("Permissions").Get(&seededRoles); err != nil {
			t.Fatal(err)
		}
		if len(seededRoles) != 2 {
			t.Fatalf("generic role catalogue = %d roles, want administrator and member", len(seededRoles))
		}
		for _, role := range seededRoles {
			if role.DisplayName == "" {
				t.Fatalf("missing display name for %s", role.Name)
			}
			if role.Name == "administrator" {
				if int64(len(role.Permissions)) != total {
					t.Fatal("role seeder did not grant every persisted permission")
				}
			} else if len(role.Permissions) != 0 {
				t.Fatalf("tenant role %s received implicit grants", role.Name)
			}
		}
		var head entities.Role
		if err := app.MakeOrm().Query().Where("name = ?", "member").FirstOrFail(&head); err != nil {
			t.Fatal(err)
		}
		if head.DisplayName != "Member" || head.Description != "Existing member description" {
			t.Fatal("role seeder did not fill a missing title while preserving its description")
		}
		if _, err := app.MakeOrm().Query().Model(&head).Update("display_name", "Colleague"); err != nil {
			t.Fatal(err)
		}
		if err := (&seeders.RoleSeeder{}).Run(); err != nil {
			t.Fatal(err)
		}
		if err := app.MakeOrm().Query().Where("name = ?", "member").FirstOrFail(&head); err != nil {
			t.Fatal(err)
		}
		if head.DisplayName != "Colleague" {
			t.Fatal("role seeder overwrote the tenant's custom title")
		}
		// Selecting the module DatabaseSeeder must execute its children itself.
		if err := app.MakeArtisan().Call("db:seed --seeder=AccessDatabaseSeeder"); err != nil {
			t.Fatal(err)
		}
		var seededUsers []entities.User
		if err := app.MakeOrm().Query().Where("email = ?", "admin@example.test").Get(&seededUsers); err != nil || len(seededUsers) != 1 {
			t.Fatalf("module DatabaseSeeder did not run its children: %v", err)
		}
		var generated []entities.User
		if err := facades.Orm().Factory().Count(2).Make(&generated); err != nil {
			t.Fatal(err)
		}
		for _, user := range generated {
			if user.ID != 0 || user.Name == "" || !strings.HasSuffix(user.Email, "@example.test") || !facades.Hash().Check("password", user.Password) {
				t.Fatal("factory did not generate valid unpersisted test attributes")
			}
		}
		count, err := app.MakeOrm().Query().Model(&entities.User{}).Count()
		if err != nil || count != 1 {
			t.Fatalf("production seeder or Make created fake users: count=%d err=%v", count, err)
		}
		hash, err = facades.Hash().Make(password)
		if err != nil {
			t.Fatal(err)
		}
		var sampleUsers []entities.User
		if err := facades.Orm().Factory().Count(2).Create(&sampleUsers, map[string]any{"Password": hash}); err != nil {
			t.Fatal(err)
		}
		if len(sampleUsers) != 2 || sampleUsers[0].Email == sampleUsers[1].Email {
			t.Fatal("factory did not create distinct users")
		}
		for _, sample := range sampleUsers {
			if sample.ID == 0 || !facades.Hash().Check(password, sample.Password) || len(sample.Roles) != 0 || len(sample.Permissions) != 0 {
				t.Fatal("factory password override, persistence or unprivileged defaults failed")
			}
			if allowed(t, repositories.NewAuthorization(), sample.ID, "core.home.view") {
				t.Fatal("factory granted dashboard access")
			}
		}
		// Run the registered production seeders independently of db:seed, then
		// use the persisted catalogue to verify the composed administrator.
		registry, err := module.Of(app)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range coredatabase.Seeders.All(registry) {
			signature := declaration.Signature()
			native := app.MakeSeeder().GetSeeder(signature)
			if native == nil {
				t.Fatalf("registered production seeder %s is missing", signature)
			}
			if err := native.Run(); err != nil {
				t.Fatalf("seed %s: %v", signature, err)
			}
		}
		// Reports is an independent test catalogue, not an installed module in
		// this fixture. Use the actual owner-checked persistence boundary: the
		// installation catalogue of the bound security.catalogue (ADR-23 R42).
		catalogue, err := facades.Resolve[coresecurity.Catalogue](coresecurity.CatalogueBinding)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := catalogue.Sync(context.Background(), "reports", []coresecurity.Permission{
				{Name: "reports.definitions.view", Label: "View module reports", Available: coresecurity.InstallationOnly},
			}); err != nil {
				t.Fatal(err)
			}
			if err := (&seeders.RoleSeeder{}).Run(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := catalogue.Sync(context.Background(), "reports", []coresecurity.Permission{
			{Name: "reports.definitions.export", Label: "Export reports", Available: coresecurity.InstallationOnly},
			{Name: "access.users.view", Label: "Conflicting owner", Available: coresecurity.InstallationOnly},
		}); err == nil {
			t.Fatal("permission ownership was silently reassigned")
		}
		exists, err := app.MakeOrm().Query().Model(&entities.Permission{}).Where("name = ?", "reports.definitions.export").Exists()
		if err != nil || exists {
			t.Fatalf("failed permission seed did not roll back: %v", err)
		}
		var expected []entities.Permission
		if err := app.MakeOrm().Query().Find(&expected); err != nil {
			t.Fatal(err)
		}
		// Keep the expected set by name so one missing and one unexpected grant
		// cannot satisfy the assertion through an equal cardinality.
		expectedNames := make(map[string]bool, len(expected))
		for _, permission := range expected {
			expectedNames[permission.Name] = true
		}
		users := repositories.NewUsers()
		if err := app.MakeArtisan().Call("db:seed"); err != nil {
			t.Fatal(err)
		}
		admin, err = users.FindByEmail(context.Background(), "admin@example.test")
		if err != nil {
			t.Fatal(err)
		}
		originalHash := admin.PasswordHash
		config.Add("AUTH_SEED_EMAIL", " ADMIN@Example.Test ")
		config.Add("AUTH_SEED_PASSWORD", "replacement-password-must-not-be-used")
		config.Add("AUTH_SEED_NAME", "Replacement name must not be used")
		for i := 0; i < 2; i++ {
			if err := app.MakeArtisan().Call("db:seed --seeder=AccessUserSeeder"); err != nil {
				t.Fatal(err)
			}
		}

		admin, err = users.FindByID(context.Background(), admin.ID)
		if err != nil {
			t.Fatal(err)
		}
		if admin.PasswordHash != originalHash || admin.Name != "Sample administrator" || admin.Roles[0].DisplayName != "Administrator" {
			t.Fatal("targeted seeding replaced existing credentials or account name")
		}
		if !allowed(t, access, admin.ID, "core.home.view") || !allowed(t, access, admin.ID, "reports.definitions.view") || len(admin.Roles) != 1 || len(admin.EffectivePermissions()) != len(expectedNames) {
			t.Fatalf("inherited/module grants missing: %#v", admin)
		}
		for _, permission := range admin.EffectivePermissions() {
			if !expectedNames[permission.Name] {
				t.Fatalf("unexpected inherited permission %s", permission.Name)
			}
		}
		var storedRoles []entities.Role
		if err := app.MakeOrm().Query().With("Users").With("Permissions").Get(&storedRoles); err != nil {
			t.Fatal(err)
		}
		if len(storedRoles) != 2 {
			t.Fatalf("roles duplicated: %d", len(storedRoles))
		}
		var permissions []entities.Permission
		if err := app.MakeOrm().Query().With("Roles").Get(&permissions); err != nil {
			t.Fatal(err)
		}
		if len(permissions) != len(expectedNames) {
			t.Fatalf("permissions duplicated: %d", len(permissions))
		}

	} else {
		admin, hash = firstAccountInTheOneTenant(t, app, accounts, password)
	}
	adminRoleName, _ := accounts.AdministratorRole()
	// allowedIn answers for an account of the realm in its scope.
	allowedIn := func(id uint, name string) bool {
		t.Helper()
		var ok bool
		accounts.Do(t, func(ctx context.Context) {
			var err error
			ok, err = access.Allows(ctx, id, name)
			if err != nil {
				t.Fatal(err)
			}
		})
		return ok
	}
	findAccount := func(email string) (*accessdomain.User, error) {
		t.Helper()
		var user *accessdomain.User
		var err error
		accounts.Users(t, func(ctx context.Context, users accessfixture.RealmUsers) {
			user, err = users.FindByEmail(ctx, email)
			if err == nil {
				user, err = users.Get(ctx, user.ID)
			}
		})
		return user, err
	}

	request := func(method, path, body string, cookie *http.Cookie, token string) *http.Response {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if token != "" {
			req.Header.Set("X-CSRF-TOKEN", token)
		}
		response, err := app.MakeRoute().Test(req)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	body := func(response *http.Response) string {
		t.Helper()
		defer response.Body.Close()
		b, e := io.ReadAll(response.Body)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	guest := request("GET", "/dashboard", "", nil, "")
	guest.Body.Close()
	if guest.StatusCode != 303 || guest.Header.Get("Location") != "/login" {
		t.Fatalf("guest backend = %d %q", guest.StatusCode, guest.Header.Get("Location"))
	}
	page := request("GET", "/login", "", nil, "")
	if !strings.Contains(body(page), `"clearHistory":true`) {
		t.Fatal("a fresh anonymous login must clear old workspace history")
	}
	cookie, token := page.Cookies()[0], page.Header.Get("X-Csrf-Token")
	repeatedLogin := request("GET", "/login", "", cookie, "")
	if strings.Contains(body(repeatedLogin), `"clearHistory":true`) {
		t.Fatal("an anonymous reload must not clear history repeatedly")
	}
	login := request("POST", "/login", url.Values{"email": {"admin@example.test"}, "password": {password}}.Encode(), cookie, token)
	for _, renewed := range login.Cookies() {
		if renewed.Name == cookie.Name && renewed.Value != "" {
			cookie = renewed
		}
	}
	if renewed := login.Header.Get("X-Csrf-Token"); renewed != "" {
		token = renewed
	}
	login.Body.Close()
	if login.StatusCode != 303 || login.Header.Get("Location") != "/dashboard" {
		t.Fatalf("seeded login = %d %q", login.StatusCode, login.Header.Get("Location"))
	}
	shared := request("GET", "/_test/shared-gate", "", cookie, "")
	body(shared)
	if shared.StatusCode != 200 {
		t.Fatalf("shared Goravel Gate denied seeded permission: %d", shared.StatusCode)
	}
	dashboard := request("GET", "/dashboard", "", cookie, "")
	html := body(dashboard)
	if dashboard.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("missing auth content security policy")
	}
	if dashboard.Header.Get("Cache-Control") != "no-store, private" || dashboard.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("auth response missing security/cache headers")
	}

	// The workspace home is a launcher: the actor, live auth apps and placeholders.
	if dashboard.StatusCode != 200 || !strings.Contains(html, "Sample administrator") || (!strings.Contains(html, `href="/admin/users"`) && !strings.Contains(html, `"/admin/users"`)) || (!strings.Contains(html, `href="/workspaces/fixture-directory"`) && !strings.Contains(html, `"/workspaces/fixture-directory"`)) {
		t.Fatalf("backend failed: %d %s", dashboard.StatusCode, html)
	}
	if strings.Contains(html, password) || strings.Contains(html, admin.PasswordHash) {
		t.Fatal("backend exposed a password")
	}
	// Effective permissions, including other modules' grants, are listed on My account.
	account := inertiatest.Visit(t, inertiatest.DoerFunc(func(req *http.Request) (*http.Response, error) {
		req.AddCookie(cookie)
		return app.MakeRoute().Test(req)
	}), "/account", "example.com")
	accountJSON, err := json.Marshal(account.Props)
	if err != nil {
		t.Fatal(err)
	}
	accountHTML := string(accountJSON)
	if account.Component != "access/auth/Account" || !strings.Contains(accountHTML, "reports.definitions.view") || !strings.Contains(accountHTML, "core.home.view") {
		t.Fatalf("account access summary failed: %s", account.Component)
	}
	if strings.Contains(accountHTML, password) || strings.Contains(accountHTML, admin.PasswordHash) {
		t.Fatal("account page exposed a password")
	}

	// Revocation takes effect immediately; the role name does not bypass it.
	homePermission := accounts.IDs(t, "permissions", "core.home.view")[0]
	adminRole := accounts.IDs(t, "roles", adminRoleName)[0]
	accounts.Exec(t, "DELETE FROM %s WHERE role_id = ? AND permission_id = ?", []string{"permission_role"}, adminRole, homePermission)
	denied := request("GET", "/dashboard", "", cookie, "")
	deniedHTML := body(denied)
	if denied.StatusCode != 403 || !strings.Contains(deniedHTML, "This workspace needs permission") {
		t.Fatalf("revoked grant = %d", denied.StatusCode)
	}
	sharedDenied := request("GET", "/_test/shared-gate", "", cookie, "")
	body(sharedDenied)
	if sharedDenied.StatusCode != 403 {
		t.Fatal("Gate kept a revoked permission")
	}
	// The previous Access grant is still held; it must not advertise or
	// redirect to Home after Core's actual Home right is revoked.
	withoutHome := inertiatest.Visit(t, inertiatest.DoerFunc(func(req *http.Request) (*http.Response, error) {
		req.AddCookie(cookie)
		return app.MakeRoute().Test(req)
	}), "/account", "example.com")
	if _, hasHomeURL := withoutHome.Props["dashboard_url"]; withoutHome.Props["can_view_dashboard"] != false || hasHomeURL {
		t.Fatal("account advertised Home without its Core grant")
	}
	revisitLogin := request("GET", "/login", "", cookie, "")
	body(revisitLogin)
	if revisitLogin.StatusCode != http.StatusFound || revisitLogin.Header.Get("Location") != "/account" {
		t.Fatal("old Access permission redirected to Home without its Core grant")
	}
	// A direct permission_user grant independently restores access.
	if accounts.Served {
		accounts.Exec(t, "INSERT INTO %s (permission_id, user_id) VALUES (?, ?)", []string{"permission_user"}, homePermission, admin.ID)
	} else {
		accounts.Exec(t, "INSERT INTO %s (tenant_id, permission_id, user_id) VALUES (?, ?, ?)", []string{"permission_user"}, accounts.Tenant, homePermission, admin.ID)
	}
	if !allowedIn(admin.ID, "core.home.view") {
		t.Fatal("direct grant missing")
	}
	restored := request("GET", "/dashboard", "", cookie, "")
	body(restored)
	if restored.StatusCode != 200 {
		t.Fatalf("direct grant backend=%d", restored.StatusCode)
	}
	if accounts.Served {
		var directPermissions []entities.Permission
		if err := app.MakeOrm().Query().With("Users").Where("name = ?", "core.home.view").Get(&directPermissions); err != nil {
			t.Fatal(err)
		}
		if len(directPermissions) != 1 || len(directPermissions[0].Users) != 1 {
			t.Fatal("inverse permission_user relationship missing")
		}
	} else if n := accounts.Count(t, "permission_user", "permission_id = ? AND user_id = ?", homePermission, admin.ID); n != 1 {
		t.Fatalf("direct grant rows = %d", n)
	}
	// Fetch the new CSRF token after login rotated the session, as a browser does.
	registerPage := request("GET", "/register", "", cookie, "")
	body(registerPage)
	token = registerPage.Header.Get("X-Csrf-Token")
	// Registration cannot smuggle roles or permissions into a privileged account.
	register := request("POST", "/register", url.Values{"name": {"Regular user"}, "email": {"regular@example.test"}, "password": {password}, "password_confirmation": {password}, "roles": {"administrator"}, "permissions": {"core.home.view"}}.Encode(), cookie, token)
	for _, renewed := range register.Cookies() {
		if renewed.Name == cookie.Name && renewed.Value != "" {
			cookie = renewed
		}
	}
	if renewed := register.Header.Get("X-Csrf-Token"); renewed != "" {
		token = renewed
	}
	register.Body.Close()
	// Registration does not sign in (SEC-015: a new and a registered address
	// get the same answer); the new person signs in themselves.
	if register.StatusCode != 303 || register.Header.Get("Location") != "/login" {
		t.Fatalf("registration = %d %q", register.StatusCode, register.Header.Get("Location"))
	}
	regularLogin := request("POST", "/login", url.Values{"email": {"regular@example.test"}, "password": {password}}.Encode(), cookie, token)
	for _, renewed := range regularLogin.Cookies() {
		if renewed.Name == cookie.Name && renewed.Value != "" {
			cookie = renewed
		}
	}
	if renewed := regularLogin.Header.Get("X-Csrf-Token"); renewed != "" {
		token = renewed
	}
	regularLogin.Body.Close()
	if regularLogin.StatusCode != 303 || regularLogin.Header.Get("Location") != "/account" {
		t.Fatalf("regular login = %d %q", regularLogin.StatusCode, regularLogin.Header.Get("Location"))
	}
	regular, err := findAccount("regular@example.test")
	if err != nil || allowedIn(regular.ID, "core.home.view") || len(regular.Roles) != 0 {
		t.Fatalf("registration escalated access: %v", err)
	}
	ordinary := request("GET", "/dashboard", "", cookie, "")
	body(ordinary)
	if ordinary.StatusCode != 403 {
		t.Fatalf("regular user backend=%d", ordinary.StatusCode)
	}
	// Framework encryption stays available for genuinely recoverable secrets.
	encrypted, err := facades.Crypt().EncryptString("round-trip-test-value")
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := facades.Crypt().DecryptString(encrypted)
	if err != nil || decrypted != "round-trip-test-value" {
		t.Fatal("framework encryption round trip failed")
	}
	if _, err := facades.Crypt().DecryptString("tampered" + encrypted); err == nil {
		t.Fatal("encryption accepted tampering")
	}
	// Shared presets supply HTTP messages and hide internal details.
	for _, kind := range []string{"failed", "error", "empty"} {
		req := httptest.NewRequest("GET", "/_test/response/"+kind, nil)
		req.Header.Set("Accept", "application/json")
		response, err := app.MakeRoute().Test(req)
		if err != nil {
			t.Fatal(err)
		}
		text := body(response)
		switch kind {
		case "failed":
			if response.StatusCode != 418 || !strings.Contains(text, "I'm a teapot") {
				t.Fatalf("default failure: %d %s", response.StatusCode, text)
			}
		case "error":
			if response.StatusCode != 500 || strings.Contains(text, "sensitive-database-details") {
				t.Fatal("internal error disclosed details")
			}
		case "empty":
			if response.StatusCode != 204 || text != "" {
				t.Fatal("no-content response has a body")
			}
		}
	}
	// Preserve normal browser redirects while invalidating all logout state.
	marked := request("GET", "/_test/session-mark", "", cookie, "")
	body(marked)
	fresh := request("GET", "/account", "", cookie, "")
	body(fresh)
	token = fresh.Header.Get("X-Csrf-Token")
	oldCookie := *cookie
	loggedOut := request("POST", "/logout", "", cookie, token)
	body(loggedOut)
	if loggedOut.StatusCode != 303 {
		t.Fatalf("logout=%d", loggedOut.StatusCode)
	}
	for _, renewed := range loggedOut.Cookies() {
		if renewed.Name == cookie.Name && renewed.Value != "" {
			cookie = renewed
		}
	}
	if cookie.Value == oldCookie.Value {
		t.Fatal("logout did not rotate session cookie")
	}
	afterLogout := request("GET", "/login", "", cookie, "")
	if text := body(afterLogout); !strings.Contains(text, `"clearHistory":true`) {
		t.Fatal("logout redirect did not clear Inertia history")
	}
	again := request("GET", "/login", "", cookie, "")
	if strings.Contains(body(again), `"clearHistory":true`) {
		t.Fatal("history clear must be one-shot")
	}
	checked := request("GET", "/_test/session-check", "", cookie, "")
	if body(checked) != "empty" {
		t.Fatal("logout retained private session state")
	}
	stale := request("GET", "/dashboard", "", &oldCookie, "")
	body(stale)
	if stale.StatusCode != 303 || stale.Header.Get("Location") != "/login" {
		t.Fatal("old session remained authenticated")
	}
	expiredLogin := request("GET", "/login", "", &oldCookie, "")
	if !strings.Contains(body(expiredLogin), `"clearHistory":true`) {
		t.Fatal("a lost authenticated session must open a new history boundary")
	}
	fresh = request("GET", "/login", "", cookie, "")
	body(fresh)
	token = fresh.Header.Get("X-Csrf-Token")
	// One limiter is shared by browser/API routes; forged forwarded IPs cannot reset it.
	for i := 0; i < 6; i++ {
		path := "/login"
		if i%2 == 1 {
			path = "/api/login"
		}
		req := httptest.NewRequest("POST", path, strings.NewReader(url.Values{"email": {"missing-throttle@example.test"}, "password": {"wrong-password"}}.Encode()))
		req.RemoteAddr = "198.51.100.77:12345"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-TOKEN", token)
		req.AddCookie(cookie)
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		response, err := app.MakeRoute().Test(req)
		if err != nil {
			t.Fatal(err)
		}
		text := body(response)
		if i < 5 && (response.StatusCode == 429 || response.StatusCode >= 500) {
			t.Fatalf("early throttle=%d %s", response.StatusCode, text)
		}
		if i == 5 && (response.StatusCode != 429 || response.Header.Get("Retry-After") == "" || !strings.Contains(text, "Too many attempts")) {
			t.Fatalf("limiter bypassed=%d %s", response.StatusCode, text)
		}
	}
	// An in-app (Inertia) sign-in over the limit goes back to the form with a
	// flashed notice: Inertia would show a 429 body in its error dialog, which
	// the CSP blocks, leaving the person without a message.
	{
		req := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"email": {"missing-throttle@example.test"}, "password": {"wrong-password"}}.Encode()))
		req.RemoteAddr = "198.51.100.77:12345"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-TOKEN", token)
		req.Header.Set("X-Inertia", "true")
		req.Header.Set("Referer", "http://"+req.Host+"/login")
		req.AddCookie(cookie)
		response, err := app.MakeRoute().Test(req)
		if err != nil {
			t.Fatal(err)
		}
		body(response)
		if response.StatusCode != 303 || response.Header.Get("Location") != "/login" || response.Header.Get("Retry-After") == "" {
			t.Fatalf("throttled Inertia sign-in = %d to %q", response.StatusCode, response.Header.Get("Location"))
		}
		next := request("GET", "/login", "", cookie, "")
		if text := body(next); !strings.Contains(text, "Too many attempts") {
			t.Fatal("the throttled sign-in notice was not flashed to the form")
		}
	}
	// Registration is independently throttled even when the payload is invalid.
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest("POST", "/api/register", strings.NewReader("email=bad"))
		req.RemoteAddr = "198.51.100.78:12345"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-TOKEN", token)
		req.AddCookie(cookie)
		response, err := app.MakeRoute().Test(req)
		if err != nil {
			t.Fatal(err)
		}
		body(response)
		expected := 422
		if i == 5 {
			expected = 429
		}
		if response.StatusCode != expected {
			t.Fatalf("register throttle %d=%d", i, response.StatusCode)
		}
	}
	// One account is limited across every peer (SEC-013): a distributed guess
	// from 31 addresses, one attempt each, is refused on the 31st.
	for i := 0; i < 31; i++ {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader(url.Values{"email": {"Distributed@Example.test"}, "password": {"wrong-password"}}.Encode()))
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:4000", i+1)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-TOKEN", token)
		req.AddCookie(cookie)
		response, err := app.MakeRoute().Test(req)
		if err != nil {
			t.Fatal(err)
		}
		body(response)
		if (i < 30) == (response.StatusCode == 429) {
			t.Fatalf("account attempt %d = %d", i+1, response.StatusCode)
		}
	}
	// Rotating IPv6 addresses inside one /64 shares one peer budget.
	for i := 0; i < 21; i++ {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader(url.Values{"email": {fmt.Sprintf("rotating%d@example.test", i)}, "password": {"wrong-password"}}.Encode()))
		req.RemoteAddr = fmt.Sprintf("[2001:db8:7:7::%x]:4000", i+1)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-TOKEN", token)
		req.AddCookie(cookie)
		response, err := app.MakeRoute().Test(req)
		if err != nil {
			t.Fatal(err)
		}
		body(response)
		if (i < 20) == (response.StatusCode == 429) {
			t.Fatalf("IPv6 /64 attempt %d = %d", i+1, response.StatusCode)
		}
	}

	// MAINT-012: grants to missing roles or permissions fail inside the
	// transaction, so no account or partial grant is written.
	for name, grants := range map[string]accesscontracts.UserAccess{
		"role":       {RoleIDs: []uint{987654321}},
		"permission": {PermissionIDs: []uint{987654321}},
	} {
		email := "dangling-" + name + "@example.test"
		accounts.Users(t, func(ctx context.Context, users accessfixture.RealmUsers) {
			err := users.CreateWithAccess(ctx, &accessdomain.User{Name: "Dangling", Email: email, PasswordHash: hash}, grants)
			if !errors.Is(err, accesscontracts.ErrRoleNotFound) && !errors.Is(err, accesscontracts.ErrPermissionNotFound) {
				t.Fatalf("dangling %s grant: %v", name, err)
			}
			if exists, err := users.EmailExists(ctx, email); err != nil || exists {
				t.Fatalf("dangling %s grant left an account: %t %v", name, exists, err)
			}
		})
	}
}

func allowed(t *testing.T, checker accesscontracts.AccountPermissions, id uint, name string) bool {
	t.Helper()
	ok, err := checker.Allows(context.Background(), id, name)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// firstAccountInTheOneTenant checks Defender's first-account command in an
// application without a tenancy provider (ADR-23 R63.1): no account without
// AUTH_SEED_*, an error for a partial configuration, then the owner of the
// one tenant, active with the given password and owner standing, with no
// installation account; a second run changes nothing. It returns the owner
// and the hash of password.
func firstAccountInTheOneTenant(t *testing.T, app foundation.Application, accounts accessfixture.Realm, password string) (*accessdomain.User, string) {
	t.Helper()
	config := facades.Config()
	config.Add("AUTH_SEED_EMAIL", "")
	config.Add("AUTH_SEED_PASSWORD", "")
	if err := (&seeders.UserSeeder{}).Run(); err != nil {
		t.Fatal(err)
	}
	if n := accounts.Count(t, "users", "1 = 1"); n != 0 {
		t.Fatalf("unconfigured seeding created %d accounts", n)
	}
	config.Add("AUTH_SEED_EMAIL", "admin@example.test")
	if err := (&seeders.UserSeeder{}).Run(); err == nil {
		t.Fatal("partial seed credentials were accepted")
	}
	config.Add("AUTH_SEED_PASSWORD", password)
	if err := app.MakeArtisan().Call("db:seed"); err != nil {
		t.Fatal(err)
	}
	owner := accounts.Account(t, "admin@example.test")
	ownerRole, _ := accounts.AdministratorRole()
	if !owner.Active() || owner.Name != "Sample administrator" || len(owner.Roles) != 1 || owner.Roles[0].Name != ownerRole || !facades.Hash().Check(password, owner.PasswordHash) {
		t.Fatalf("first account = %+v; want the active owner of tenant %d", owner, accounts.Tenant)
	}
	if n, err := app.MakeOrm().Query().Model(&entities.User{}).Count(); err != nil || n != 0 {
		t.Fatalf("installation accounts = %d, %v; want none", n, err)
	}
	// A permission synced after the command is the owner's too (R43).
	catalogue, err := facades.Resolve[coresecurity.Catalogue](coresecurity.CatalogueBinding)
	if err != nil {
		t.Fatal(err)
	}
	accounts.Do(t, func(ctx context.Context) {
		if _, err := catalogue.Sync(ctx, "reports", []coresecurity.Permission{{Name: "reports.definitions.view", Label: "View module reports", Available: coresecurity.Everywhere}}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"access.users.invite", "reports.definitions.view", "core.home.view"} {
			if ok, err := repositories.NewAuthorization().Allows(ctx, owner.ID, name); err != nil || !ok {
				t.Fatalf("owner Allows(%s) = %v, %v", name, ok, err)
			}
		}
	})
	// A second run changes nothing: no new password, name or role.
	config.Add("AUTH_SEED_EMAIL", " ADMIN@Example.Test ")
	config.Add("AUTH_SEED_PASSWORD", "replacement-password-must-not-be-used")
	config.Add("AUTH_SEED_NAME", "Replacement name must not be used")
	for i := 0; i < 2; i++ {
		if err := app.MakeArtisan().Call("db:seed --seeder=AccessUserSeeder"); err != nil {
			t.Fatal(err)
		}
	}
	again := accounts.Account(t, "admin@example.test")
	if again.PasswordHash != owner.PasswordHash || again.Name != owner.Name || len(again.Roles) != 1 || accounts.Count(t, "users", "1 = 1") != 1 {
		t.Fatalf("a second run changed the owner: %+v", again)
	}
	hash, err := facades.Hash().Make(password)
	if err != nil {
		t.Fatal(err)
	}
	return again, hash
}
