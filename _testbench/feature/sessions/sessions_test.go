package sessions_test

import (
	"fmt"
	"github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/kernel/scope"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	accessfixture "app/tests/packages/access/feature/fixture"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"

	frameworkhash "github.com/goravel/framework/hash"
)

const (
	password = "Synthetic-sessions-fixture-238!"
	formType = "application/x-www-form-urlencoded"
	firefox  = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
)

func form(values url.Values) *strings.Reader { return strings.NewReader(values.Encode()) }

func security(c *featuretest.Client) map[string]any {
	return c.Page("/account").Props["security"].(map[string]any)
}

func list(value any) []map[string]any {
	out := []map[string]any{}
	for _, item := range value.([]any) {
		out = append(out, item.(map[string]any))
	}
	return out
}

// visit requests a page as the client's browser, without following
// redirects, and returns the status and the Location.
func visit(c *featuretest.Client, path string) (int, string) {
	request := httptest.NewRequest("GET", "http://"+c.Host+path, nil)
	request.Header.Set("Accept", "text/html")
	for _, cookie := range c.Cookies {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	c.Router.ServeHTTP(recorder, request)
	return recorder.Code, recorder.Header().Get("Location")
}

var linkPattern = regexp.MustCompile(`https?://\S+`)

func invitation(t *testing.T, to string) string {
	t.Helper()
	mailer, _ := facades.Resolve[corecontracts.Mailer](corecontracts.MailerBinding)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		for _, m := range mailer.(corecontracts.MailLog).Sent() {
			if m.To == to && strings.Contains(m.Text, "/invitation/") {
				parsed, _ := url.Parse(linkPattern.FindString(m.Text))
				return parsed.Path
			}
		}
	}
	t.Fatalf("no invitation to %s", to)
	return ""
}

// M-ACCOUNTS ACC-02: the session index (list, revoke, history, password
// change and deactivation) and invitations.
func TestSessionsAndInvitations(t *testing.T) {
	config := facades.Config()
	directory := t.TempDir()
	for key, value := range map[string]any{
		"labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(directory, "landlord.sqlite"),
		"session.default": "file", "session.files": filepath.Join(directory, "sessions"), "session.gc_interval": -1,
		"hashing.bcrypt.rounds": 4, "AUTH_SEED_EMAIL": "platform@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Platform operator",
		"TENANT_SHARED_CONNECTION": "sqlite", "TENANT_LOCK_DIRECTORY": filepath.Join(directory, "locks"), "TENANT_SQLITE_DATABASES": 0,
		"filesystems.disks.local.root": filepath.Join(directory, "disk"), "DOCUMENTATION_BACKGROUND": false,
	} {
		previous := config.Get(key)
		config.Add(key, value)
		t.Cleanup(func() { config.Add(key, previous) })
	}
	app := accessfixture.Boot(t)
	accessfixture.InstallLocalisation(t, app)
	accessfixture.InstallMail(app)
	for _, command := range []string{"migrate", accessfixture.InstallModulesCommand(t, app), "db:seed"} {
		if err := app.MakeArtisan().Call(command); err != nil {
			t.Fatal(command, err)
		}
	}
	pool, _ := app.MakeOrm().DB()
	browser := func(host string) *featuretest.Client {
		c := featuretest.New(t, app.MakeRoute(), host)
		c.Headers["User-Agent"] = firefox
		return c
	}

	// Two browsers: each sees both, and knows which one it is.
	first, second := browser("localhost"), browser("localhost")
	first.Login("platform@example.test", password)
	second.Login("platform@example.test", password)
	open := list(security(first)["sessions"])
	if len(open) != 2 || open[0]["device"] != "Firefox · Linux" || open[0]["address"] == "" {
		t.Fatalf("sessions = %v", open)
	}
	var other map[string]any
	for _, s := range open {
		if s["current"] == true {
			if s["revoke_url"] != nil {
				t.Fatal("the current session offers revoke")
			}
		} else {
			other = s
		}
	}
	if other == nil || security(first)["revoke_others_url"] != "/account/sessions/revoke-others" {
		t.Fatalf("no other session: %v", open)
	}

	// Revoking it signs that browser out on its next request.
	first.Send("POST", other["revoke_url"].(string), form(url.Values{}), formType, "", 303)
	second.JSON("GET", "/api/me", nil, 401)
	first.JSON("GET", "/api/me", nil, 200)
	first.Send("POST", other["revoke_url"].(string), form(url.Values{}), formType, "", 303) // already ended
	if message := first.Page("/account").Props["message"]; !strings.Contains(fmt.Sprint(message), "already ended") {
		t.Fatalf("second revoke = %v", message)
	}
	history := list(security(first)["history"])
	revoked := 0
	for _, entry := range history {
		if entry["ended"] == "revoked" && entry["current"] == false {
			revoked++
		}
	}
	if len(history) != 2 || revoked != 1 {
		t.Fatalf("history = %v", history)
	}

	// Sign out everywhere else.
	third := browser("localhost")
	third.Login("platform@example.test", password)
	first.Send("POST", "/account/sessions/revoke-others", form(url.Values{}), formType, "", 303)
	third.JSON("GET", "/api/me", nil, 401)
	first.JSON("GET", "/api/me", nil, 200)

	// A password change ends the other sessions; this browser stays signed in.
	fourth := browser("localhost")
	fourth.Login("platform@example.test", password)
	first.Send("POST", "/account/password", form(url.Values{"current_password": {password}, "password": {"Changed-sessions-fixture-55!"}, "password_confirmation": {"Changed-sessions-fixture-55!"}}), formType, "", 303)
	fourth.JSON("GET", "/api/me", nil, 401)
	first.JSON("GET", "/api/me", nil, 200)
	var ended int
	_ = pool.QueryRow("SELECT COUNT(*) FROM account_sessions WHERE ended_reason = 'password_changed'").Scan(&ended)
	if ended < 1 || len(list(security(first)["sessions"])) != 1 {
		t.Fatalf("after the password change: %d ended, %v open", ended, security(first)["sessions"])
	}

	// Signing out closes this browser's entry.
	first.Send("POST", "/logout", form(url.Values{}), formType, "", 303)
	var signedOut int
	_ = pool.QueryRow("SELECT COUNT(*) FROM account_sessions WHERE ended_reason = 'signed_out'").Scan(&signedOut)
	if signedOut != 1 {
		t.Fatalf("signed-out entries = %d", signedOut)
	}

	// Tenant: an administrator invites a person by email.
	platform := browser("localhost")
	platform.Login("platform@example.test", "Changed-sessions-fixture-55!")
	tenant := featuretest.ID(platform.JSON("POST", "/api/admin/tenants", map[string]any{"name": "Northwind", "slug": "northwind"}, 201)["tenant"])
	platform.JSON("POST", fmt.Sprintf("/api/admin/tenants/%d/domains", tenant), map[string]any{"host": "northwind.example.test"}, 204)
	if err := app.MakeArtisan().Call(fmt.Sprintf("tenant:migrate --tenant=%d", tenant)); err != nil {
		t.Fatal(err)
	}
	operations, _ := facades.Resolve[tenancy.Tenants](tenancy.TenantsBinding)
	accounts, _ := facades.Resolve[corecontracts.TenantAccounts](corecontracts.TenantAccountsBinding)
	scoped, release, err := operations.Enter(t.Context(), scope.TenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := accounts.ProvisionOwner(scoped, corecontracts.TenantOwnerInput{Name: "Owner", Email: "owner@example.test", Password: password}); err != nil {
		t.Fatal(err)
	}
	// Complete the explicit owner-onboarding flow: ProvisionOwner grants
	// Access's catalogue; the installer adds all registered tenant rights,
	// including Core Home, while the same tenant operation lock is held.
	installer, err := facades.Resolve[corecontracts.TenantPermissionInstaller](corecontracts.TenantPermissionsBinding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InstallRegistered(scoped, true); err != nil {
		t.Fatal(err)
	}
	release()
	owner := browser("northwind.example.test")
	owner.Login("owner@example.test", password)
	// D10: a signed-in person opening "/" or the sign-in page lands on the
	// home of their own realm, never on the sign-in form.
	for _, signedIn := range []*featuretest.Client{platform, owner} {
		if !featuretest.ModuleInstalled(app, "cms") {
			if status, to := visit(signedIn, "/"); status != 302 || to != "/login" {
				t.Fatalf("%s / = %d to %q", signedIn.Host, status, to)
			}
		}
		if status, to := visit(signedIn, "/login"); status != 302 || to != "/dashboard" {
			t.Fatalf("%s /login while signed in = %d to %q", signedIn.Host, status, to)
		}
		if home := signedIn.Page("/dashboard"); home.Component != "core/workspace/Home" {
			t.Fatalf("%s home = %s", signedIn.Host, home.Component)
		}
	}
	if status, _ := visit(browser("northwind.example.test"), "/login"); status != 200 {
		t.Fatalf("signed-out /login = %d", status)
	}
	owner.JSON("POST", "/admin/users", map[string]any{"name": "Invited Person", "email": "invited@example.test", "invite": "1"}, 201)
	var invitedID uint64
	var status string
	_ = pool.QueryRow("SELECT id, status FROM member_users WHERE tenant_id = ? AND email = ?", tenant, "invited@example.test").Scan(&invitedID, &status)
	if status != "invited" {
		t.Fatalf("invited status = %q", status)
	}
	link := invitation(t, "invited@example.test")
	if !strings.HasPrefix(link, "/invitation/") {
		t.Fatalf("invitation link = %s", link)
	}
	// The invitation is offered from the user drawer while it is pending.
	drawer := owner.Page(fmt.Sprintf("/admin/users/%d", invitedID)).Props["drawer"].(map[string]any)["view"].(map[string]any)
	if drawer["inviteAction"] != fmt.Sprintf("/admin/users/%d/invitation", invitedID) {
		t.Fatalf("drawer = %v", drawer)
	}
	// An invited person cannot sign in, and the link only works on its host.
	stranger := browser("northwind.example.test")
	stranger.Send("GET", "/login", nil, "", "text/html", 200)
	stranger.JSON("POST", "/api/login", map[string]any{"email": "invited@example.test", "password": password}, 401)
	if browser("localhost").Page(link).Props["valid"] != false {
		t.Fatal("a tenant invitation works on the platform host")
	}
	page := stranger.Page(link)
	if page.Component != "access/auth/AcceptInvitation" || page.Props["valid"] != true || page.Props["email"] != "invited@example.test" {
		t.Fatalf("invitation page = %v", page.Props)
	}
	stranger.Send("POST", link, form(url.Values{"password": {password}, "password_confirmation": {password}}), formType, "", 303)
	stranger.JSON("GET", "/api/me", nil, 200)
	if overview := security(stranger); overview["email_verified"] != true || len(list(overview["sessions"])) != 1 {
		t.Fatalf("after accepting: %v", overview)
	}
	if browser("northwind.example.test").Page(link).Props["valid"] != false {
		t.Fatal("an accepted invitation is still offered")
	}
	owner.Send("POST", fmt.Sprintf("/admin/users/%d/invitation", invitedID), form(url.Values{}), formType, "", 303)
	if message := owner.Page("/admin/users").Props["message"]; !strings.Contains(fmt.Sprint(message), "not waiting") {
		t.Fatalf("resending to an active account = %v", message)
	}

	// Deactivation ends the person's sessions at once.
	owner.Send("POST", fmt.Sprintf("/admin/users/%d/status", invitedID), form(url.Values{"status": {"inactive"}}), formType, "", 303)
	stranger.JSON("GET", "/api/me", nil, 401)
	_ = pool.QueryRow("SELECT ended_reason FROM member_account_sessions WHERE tenant_id = ? AND user_id = ?", tenant, invitedID).Scan(&status)
	if status != "deactivated" {
		t.Fatalf("after deactivation the entry = %q", status)
	}
	// A platform session cannot be revoked from a tenant account.
	var platformSession string
	_ = pool.QueryRow("SELECT id FROM account_sessions WHERE ended_at IS NULL LIMIT 1").Scan(&platformSession)
	owner.Send("POST", "/account/sessions/"+platformSession+"/revoke", form(url.Values{}), formType, "", 303)
	platform.JSON("GET", "/api/me", nil, 200)

	// GORA-06: a hash made under other bcrypt rounds is upgraded at sign-in
	// (Hash.NeedsRehash), in both realms. The signing-in browser is stamped
	// with the new hash; the account's other sessions end as "rehashed".
	stale := func(secret string) string {
		previous := config.Get("hashing.bcrypt.rounds")
		config.Add("hashing.bcrypt.rounds", 5)
		defer config.Add("hashing.bcrypt.rounds", previous)
		hash, err := frameworkhash.NewBcrypt(config).Make(secret)
		if err != nil {
			t.Fatal(err)
		}
		return hash
	}
	hasher := app.MakeHash()
	app.MakeCache().Flush() // this test already used the peer's sign-in budget
	for _, realm := range []struct {
		host, email, secret, table, scope string
		args                              []any
		other                             *featuretest.Client
	}{
		{"localhost", "platform@example.test", "Changed-sessions-fixture-55!", "users", "", nil, platform},
		{"northwind.example.test", "owner@example.test", password, "member_users", "tenant_id = ? AND ", []any{tenant}, owner},
	} {
		old := stale(realm.secret)
		if !hasher.NeedsRehash(old) {
			t.Fatal("fixture hash is not stale")
		}
		if _, err := pool.Exec("UPDATE "+realm.table+" SET password = ? WHERE "+realm.scope+"email = ?", append(append([]any{old}, realm.args...), realm.email)...); err != nil {
			t.Fatal(err)
		}
		upgraded := browser(realm.host)
		upgraded.Login(realm.email, realm.secret)
		upgraded.JSON("GET", "/api/me", nil, 200)
		realm.other.JSON("GET", "/api/me", nil, 401)
		var stored string
		if err := pool.QueryRow("SELECT password FROM "+realm.table+" WHERE "+realm.scope+"email = ?", append(append([]any{}, realm.args...), realm.email)...).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored == old || hasher.NeedsRehash(stored) || !hasher.Check(realm.secret, stored) {
			t.Fatalf("%s: stored hash was not upgraded", realm.host)
		}
	}
	var rehashed int
	_ = pool.QueryRow("SELECT (SELECT COUNT(*) FROM account_sessions WHERE ended_reason = 'rehashed') + (SELECT COUNT(*) FROM member_account_sessions WHERE ended_reason = 'rehashed')").Scan(&rehashed)
	if rehashed < 2 {
		t.Fatalf("sessions ended by rehash = %d, want one per realm at least", rehashed)
	}
}
