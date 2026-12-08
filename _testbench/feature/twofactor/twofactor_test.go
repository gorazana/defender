package twofactor_test

import (
	"fmt"
	"github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/kernel/scope"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	coresecurity "github.com/gorazana/core/contracts/security"

	accessfixture "app/tests/packages/access/feature/fixture"

	http "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/contracts/route"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/http/featuretest"
	accesscontracts "github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/domain"
)

const (
	password = "Synthetic-two-factor-fixture-419!"
	formType = "application/x-www-form-urlencoded"
)

func form(values url.Values) *strings.Reader { return strings.NewReader(values.Encode()) }

// code is the authenticator code for the step offset from now.
func code(t *testing.T, secret string, offset int64) string {
	t.Helper()
	raw, err := domain.ParseTOTPSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	return domain.TOTPCode(raw, domain.TOTPStep(time.Now())+offset)
}

// enrol turns two-step verification on and returns the secret and codes.
func enrol(t *testing.T, c *featuretest.Client) (string, []string, string) {
	t.Helper()
	if step := c.Page("/account/two-factor").Props["step"]; step != "password" {
		t.Fatalf("first step = %v", step)
	}
	c.Send("POST", "/account/two-factor/start", form(url.Values{"current_password": {"wrong-password"}}), formType, "", 303)
	if errs := c.Page("/account/two-factor").Props["errors"].(map[string]any); errs["current_password"] == nil {
		t.Fatalf("a wrong password was accepted: %v", errs)
	}
	c.Send("POST", "/account/two-factor/start", form(url.Values{"current_password": {password}}), formType, "", 303)
	scan := c.Page("/account/two-factor").Props
	secret, _ := scan["secret"].(string)
	if scan["step"] != "scan" || secret == "" || len(scan["qr"].([]any)) < 21 {
		t.Fatalf("scan step = %v", scan["step"])
	}
	c.Send("POST", "/account/two-factor/confirm", form(url.Values{"code": {"000000"}}), formType, "", 303)
	if errs := c.Page("/account/two-factor").Props["errors"].(map[string]any); errs["code"] == nil {
		t.Fatal("a wrong code turned it on")
	}
	enrolledCode := code(t, secret, 0)
	c.Send("POST", "/account/two-factor/confirm", form(url.Values{"code": {enrolledCode}}), formType, "", 303)
	shown := c.Page("/account/two-factor").Props
	codes := []string{}
	for _, item := range shown["codes"].([]any) {
		codes = append(codes, item.(string))
	}
	if shown["step"] != "codes" || len(codes) != 10 {
		t.Fatalf("codes step = %v", shown)
	}
	// Shown once: the next visit manages instead.
	if again := c.Page("/account/two-factor").Props; again["step"] != "manage" || again["codes_left"].(float64) != 10 {
		t.Fatalf("after the codes = %v", again)
	}
	return secret, codes, enrolledCode
}

// signIn passes the password step and returns the held client.
func signIn(t *testing.T, c *featuretest.Client, email string) {
	t.Helper()
	c.Send("GET", "/login", nil, "", "text/html", 200)
	if reply := c.JSON("POST", "/api/login", map[string]any{"email": email, "password": password}, 202); reply["two_factor"] != "/login/two-factor" {
		t.Fatalf("password step = %v", reply)
	}
	c.JSON("GET", "/api/me", nil, 401)
	if page := c.Page("/login/two-factor"); page.Component != "access/auth/TwoFactorChallenge" {
		t.Fatalf("challenge = %s", page.Component)
	}
}

// resetThrottle clears the sign-in rate limits (synthetic test cache).
func resetThrottle(t *testing.T) {
	t.Helper()
	if !facades.Cache().Flush() {
		t.Fatal("the test cache could not be flushed")
	}
}

// M-ACCOUNTS ACC-03: TOTP enrolment, the sign-in challenge, recovery codes,
// the required-MFA setting and the audited administrator reset.
func TestTwoFactor(t *testing.T) {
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
	app := accessfixture.Boot(t, func(router route.Router) {
		// Test-only adapter supplies a verified identity; production OIDC stays in SSO.
		router.Post("/_test/external-sign-in", func(ctx http.Context) http.Response {
			bridge, e := facades.Resolve[accesscontracts.ExternalIdentities](accesscontracts.ExternalIdentitiesBinding)
			if e != nil {
				t.Fatal(e)
			}
			result, e := bridge.SignIn(ctx, accesscontracts.VerifiedExternalIdentity{Subject: "member-sso", Email: "member@example.test", EmailVerified: true}, accesscontracts.ExternalProviderPolicy{ProviderID: "fixture", AllowedDomains: []string{"example.test"}})
			if e != nil {
				return ctx.Response().Json(401, http.Json{"error": "rejected"})
			}
			if result.PendingMFA {
				return ctx.Response().Json(202, http.Json{"pending": true})
			}
			return ctx.Response().Json(200, http.Json{"pending": false})
		})
	})
	accessfixture.InstallLocalisation(t, app)
	policy := accessfixture.InstallSettings(app)
	audit := accessfixture.InstallAudit(app)
	notifier := accessfixture.InstallNotifications(app)
	for _, command := range []string{"migrate", accessfixture.InstallModulesCommand(t, app), "db:seed"} {
		if err := app.MakeArtisan().Call(command); err != nil {
			t.Fatal(command, err)
		}
	}
	pool, _ := app.MakeOrm().DB()

	// Platform: enrol; the secret is stored encrypted.
	platform := featuretest.New(t, app.MakeRoute(), "localhost")
	platform.Login("platform@example.test", password)
	secret, codes, enrolledCode := enrol(t, platform)
	var stored string
	_ = pool.QueryRow("SELECT mfa_secret FROM users WHERE email = 'platform@example.test'").Scan(&stored)
	if stored == "" || strings.Contains(stored, secret) {
		t.Fatal("the secret is not stored encrypted")
	}
	if security := platform.Page("/account").Props["security"].(map[string]any); security["two_factor"] != true {
		t.Fatalf("overview = %v", security)
	}

	// Sign-in now needs a code; a code is accepted once.
	second := featuretest.New(t, app.MakeRoute(), "localhost")
	signIn(t, second, "platform@example.test")
	// Replay the actual enrollment code even when setup crossed a TOTP time step.
	second.Send("POST", "/login/two-factor", form(url.Values{"code": {enrolledCode}}), formType, "", 303)
	if errs := second.Page("/login/two-factor").Props["errors"].(map[string]any); errs["code"] == nil {
		t.Fatal("a used code was accepted")
	}
	second.Send("POST", "/login/two-factor", form(url.Values{"code": {code(t, secret, 1)}}), formType, "", 303)
	second.JSON("GET", "/api/me", nil, 200)

	// A recovery code works once, and says so.
	third := featuretest.New(t, app.MakeRoute(), "localhost")
	signIn(t, third, "platform@example.test")
	third.Send("POST", "/login/two-factor", form(url.Values{"code": {strings.ToUpper(codes[0])}}), formType, "", 303)
	if notice := third.Page("/account").Props["notice"].(map[string]any); notice["tone"] != "warning" {
		t.Fatalf("recovery notice = %v", notice)
	}
	third.JSON("GET", "/api/me", nil, 200)
	fourth := featuretest.New(t, app.MakeRoute(), "localhost")
	signIn(t, fourth, "platform@example.test")
	fourth.Send("POST", "/login/two-factor", form(url.Values{"code": {codes[0]}}), formType, "", 303)
	fourth.JSON("GET", "/api/me", nil, 401)

	// Five wrong codes drop the held sign-in.
	for range 4 {
		fourth.Send("POST", "/login/two-factor", form(url.Values{"code": {"111111"}}), formType, "", 303)
	}
	if fourth.Last.Get("Location") != "/login" {
		t.Fatalf("after five wrong codes: %s", fourth.Last.Get("Location"))
	}
	fourth.Send("POST", "/login/two-factor", form(url.Values{"code": {code(t, secret, 0)}}), formType, "", 303)
	fourth.JSON("GET", "/api/me", nil, 401)
	fourth.Send("GET", "/login/two-factor", nil, "", "text/html", 303)

	// New codes need the password and replace the old ones.
	platform.Send("POST", "/account/two-factor/recovery-codes", form(url.Values{"current_password": {password}}), formType, "", 303)
	if fresh := platform.Page("/account/two-factor").Props; fresh["step"] != "codes" || fresh["codes"].([]any)[0] == codes[1] {
		t.Fatalf("new codes = %v", fresh["step"])
	}
	fifth := featuretest.New(t, app.MakeRoute(), "localhost")
	signIn(t, fifth, "platform@example.test")
	fifth.Send("POST", "/login/two-factor", form(url.Values{"code": {codes[1]}}), formType, "", 303)
	fifth.JSON("GET", "/api/me", nil, 401)

	// A1: a held sign-in is bound to the password it was held with. A change
	// made elsewhere while it is held ends it, even with a valid code, and
	// the code is not used up.
	resetThrottle(t) // the earlier steps used this account's per-minute budgets
	platform.Send("POST", "/account/two-factor/recovery-codes", form(url.Values{"current_password": {password}}), formType, "", 303)
	freshCodes := []string{}
	for _, item := range platform.Page("/account/two-factor").Props["codes"].([]any) {
		freshCodes = append(freshCodes, item.(string))
	}
	stale := featuretest.New(t, app.MakeRoute(), "localhost")
	signIn(t, stale, "platform@example.test")
	changed := "Changed-two-factor-fixture-73!"
	platform.Send("POST", "/account/password", form(url.Values{"current_password": {password}, "password": {changed}, "password_confirmation": {changed}}), formType, "", 303)
	stale.JSON("POST", "/api/login/two-factor", map[string]any{"code": freshCodes[0]}, 401)
	stale.JSON("GET", "/api/me", nil, 401)
	stale.Send("GET", "/login/two-factor", nil, "", "text/html", 303)
	platform.Page("/account") // the change rotated the session and its CSRF token
	platform.Send("POST", "/account/password", form(url.Values{"current_password": {changed}, "password": {password}, "password_confirmation": {password}}), formType, "", 303)
	platform.Page("/account")
	resumed := featuretest.New(t, app.MakeRoute(), "localhost")
	signIn(t, resumed, "platform@example.test")
	resumed.JSON("POST", "/api/login/two-factor", map[string]any{"code": freshCodes[0]}, 200)
	resumed.JSON("GET", "/api/me", nil, 200)

	// Tenant: the realm requires two-step verification.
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
	release()
	setPolicy := func(key, value string) {
		t.Helper()
		ctx, release, err := operations.Enter(t.Context(), scope.TenantID(tenant))
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if err := policy.Set(ctx, key, value); err != nil {
			t.Fatal(err)
		}
	}
	owner := featuretest.New(t, app.MakeRoute(), "northwind.example.test")
	owner.Login("owner@example.test", password)
	owner.JSON("POST", "/admin/users", map[string]any{"name": "Member", "email": "member@example.test", "password": password, "password_confirmation": password}, 201)
	var linksMemberID uint
	if e := pool.QueryRow("SELECT id FROM member_users WHERE tenant_id = ? AND email = ?", tenant, "member@example.test").Scan(&linksMemberID); e != nil {
		t.Fatal(e)
	}
	linkScope, linkRelease, e := operations.Enter(t.Context(), scope.TenantID(tenant))
	if e != nil {
		t.Fatal(e)
	}
	if _, e := (repositories.ExternalIdentities{}).Resolve(linkScope, accesscontracts.VerifiedExternalIdentity{Subject: "member-sso", Email: "member@example.test", EmailVerified: true}, accesscontracts.ExternalProviderPolicy{ProviderID: "fixture", AllowedDomains: []string{"example.test"}}, true); e != nil {
		t.Fatal(e)
	}
	linkRelease()
	setPolicy("access.security.mfa_required", "true")
	// Until the owner turns it on, every ability is refused; the account
	// page says why and leads to the setup.
	owner.Send("GET", "/admin/users", nil, "", "text/html", 403)
	owner.JSON("GET", fmt.Sprintf("/api/admin/users/%d/external-identities", linksMemberID), nil, 403)
	owner.JSON("GET", "/api/account/external-identities", nil, 200)
	if security := owner.Page("/account").Props["security"].(map[string]any); security["two_factor_required"] != true {
		t.Fatalf("tenant overview = %v", security)
	}
	ownerSecret, ownerCodes, _ := enrol(t, owner)
	owner.Send("GET", "/admin/users", nil, "", "text/html", 200)
	if links := owner.JSON("GET", fmt.Sprintf("/api/admin/users/%d/external-identities", linksMemberID), nil, 200)["data"].([]any); len(links) != 1 {
		t.Fatal("enrolled administrator cannot read linked identity", links)
	}
	if page := owner.Page("/account/two-factor").Props; page["required"] != true {
		t.Fatalf("after enrolling, required = %v", page["required"])
	}
	// Required: it cannot be turned off.
	owner.Send("POST", "/account/two-factor/disable", form(url.Values{"current_password": {password}}), formType, "", 303)
	if message := owner.Page("/account/two-factor").Props["message"]; !strings.Contains(fmt.Sprint(message), "required") {
		t.Fatalf("turning off when required = %v", message)
	}
	// The platform operator's tenant-independent setting is untouched.
	platform.Send("GET", "/admin/users", nil, "", "text/html", 200)

	// The member enrols too; the owner resets it (audited, the member is told).
	member := featuretest.New(t, app.MakeRoute(), "northwind.example.test")
	member.Login("member@example.test", password)
	member.Send("GET", "/dashboard", nil, "", "text/html", 403)
	_, memberCodes, _ := enrol(t, member)
	// Real bridge -> rotated pending session -> existing Access MFA challenge.
	// The member is ordinary under required SSO; only an external hold may resume.
	requiredScope, requiredRelease, e := operations.Enter(t.Context(), scope.TenantID(tenant))
	if e != nil {
		t.Fatal(e)
	}
	installer, _ := facades.Resolve[corecontracts.TenantPermissionInstaller](corecontracts.TenantPermissionsBinding)
	if _, e = installer.Install(requiredScope, []coresecurity.Permission{{Name: "sso.providers.manage"}}, true); e != nil {
		t.Fatal(e)
	}
	var recoveryID uint
	if e = pool.QueryRow("SELECT id FROM member_users WHERE tenant_id = ? AND email = ?", tenant, "owner@example.test").Scan(&recoveryID); e != nil {
		t.Fatal(e)
	}
	if e = (repositories.ExternalIdentities{}).SavePolicy(requiredScope, accesscontracts.SSOPolicy{Required: true, BreakGlassUserID: recoveryID}); e != nil {
		t.Fatal(e)
	}
	requiredRelease()
	external := featuretest.New(t, app.MakeRoute(), "northwind.example.test")
	external.Send("GET", "/login", nil, "", "text/html", 200)
	external.JSON("POST", "/api/login", map[string]any{"email": "member@example.test", "password": password}, 401)
	external.JSON("POST", "/_test/external-sign-in", map[string]any{}, 202)
	external.JSON("GET", "/api/me", nil, 401)
	external.Page("/login/two-factor")
	external.JSON("POST", "/api/login/two-factor", map[string]any{"code": "not-a-code"}, 422)
	external.JSON("GET", "/api/me", nil, 401)
	external.JSON("POST", "/api/login/two-factor", map[string]any{"code": memberCodes[0]}, 200)
	external.JSON("GET", "/api/me", nil, 200)
	external.JSON("POST", "/api/login/two-factor", map[string]any{"code": memberCodes[0]}, 401)
	requiredScope, requiredRelease, e = operations.Enter(t.Context(), scope.TenantID(tenant))
	if e != nil {
		t.Fatal(e)
	}
	users, _, _, _, e := repositories.NewMemberRepositories(requiredScope)
	if e != nil {
		t.Fatal(e)
	}
	recoveryOwner, e := users.FindByID(requiredScope, recoveryID)
	if e != nil {
		t.Fatal(e)
	}
	recoveryAccount := &domain.User{Name: "Recovery", Email: "recovery@example.test", PasswordHash: "!fixture", Status: domain.StatusActive}
	if e = users.CreateWithAccess(requiredScope, recoveryAccount, accesscontracts.UserAccess{RoleIDs: []uint{recoveryOwner.Roles[0].ID}}); e != nil {
		t.Fatal(e)
	}
	if e = (repositories.ExternalIdentities{}).SavePolicy(requiredScope, accesscontracts.SSOPolicy{Required: true, BreakGlassUserID: recoveryAccount.ID}); e != nil {
		t.Fatal(e)
	}
	requiredRelease()
	for _, action := range []string{"status", "delete"} {
		reply := owner.JSON("POST", fmt.Sprintf("/admin/users/%d/%s", recoveryAccount.ID, action), map[string]any{"status": "inactive"}, 409)
		if !strings.Contains(fmt.Sprint(reply["message"]), "recovery administrator") {
			t.Fatal("missing actionable recovery conflict", reply)
		}
	}
	requiredScope, requiredRelease, e = operations.Enter(t.Context(), scope.TenantID(tenant))
	if e != nil {
		t.Fatal(e)
	}
	if e = (repositories.ExternalIdentities{}).SavePolicy(requiredScope, accesscontracts.SSOPolicy{}); e != nil {
		t.Fatal(e)
	}
	requiredRelease()
	var memberID uint64
	_ = pool.QueryRow("SELECT id FROM member_users WHERE tenant_id = ? AND email = ?", tenant, "member@example.test").Scan(&memberID)
	drawer := owner.Page(fmt.Sprintf("/admin/users/%d", memberID)).Props["drawer"].(map[string]any)["view"].(map[string]any)
	if drawer["resetTwoFactorAction"] != fmt.Sprintf("/admin/users/%d/two-factor/reset", memberID) {
		t.Fatalf("drawer = %v", drawer)
	}
	owner.Send("POST", fmt.Sprintf("/admin/users/%d/two-factor/reset", memberID), form(url.Values{}), formType, "", 303)
	var enabled int
	if err := pool.QueryRow("SELECT COUNT(*) FROM member_users WHERE tenant_id = ? AND id = ? AND mfa_enabled_at IS NOT NULL", tenant, memberID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	events := audit.Events(tenant, "access.user.two_factor_reset")
	notices := notifier.ForRecipient(tenant, uint(memberID), "access.two_factor_changed")
	deliveryKeys := map[string]bool{}
	for _, notice := range notices {
		if notice.DedupeKey != "" {
			deliveryKeys[notice.DedupeKey] = true
		}
	}
	if enabled != 0 || len(events) != 1 || len(deliveryKeys) < 2 {
		t.Fatalf("after the reset: enabled %d, audit %d, distinct notices %d", enabled, len(events), len(deliveryKeys))
	}
	if events[0].SubjectID != fmt.Sprint(memberID) || events[0].Outcome != corecontracts.AuditSuccess {
		t.Fatalf("reset audit targeted the wrong member: %+v", events[0])
	}
	// By role: only holders of a listed role must use it.
	var ownerRole string
	_ = pool.QueryRow("SELECT r.name FROM member_roles r JOIN member_role_user ru ON ru.tenant_id = r.tenant_id AND ru.role_id = r.id JOIN member_users u ON u.tenant_id = ru.tenant_id AND u.id = ru.user_id WHERE u.tenant_id = ? AND u.email = ?", tenant, "owner@example.test").Scan(&ownerRole)
	setPolicy("access.security.mfa_required", "false")
	setPolicy("access.security.mfa_roles", strings.ToUpper(ownerRole)+", unknown")
	if security := member.Page("/account").Props["security"].(map[string]any); ownerRole == "" || security["two_factor_required"] != false {
		t.Fatalf("a member without the role must enrol (role %q): %v", ownerRole, security)
	}
	if page := owner.Page("/account/two-factor").Props; page["required"] != true {
		t.Fatal("the role policy does not apply to its holder")
	}
	// Stored surrounding whitespace keeps the same role policy. Empty comma
	// fields are ignored, and role matching retains its case-insensitive form.
	setPolicy("access.security.mfa_roles", "\u2003 \t"+strings.ToUpper(ownerRole)+" \t, , unknown\r\n ")
	if security := member.Page("/account").Props["security"].(map[string]any); security["two_factor_required"] != false {
		t.Fatalf("stored role whitespace required MFA from a non-holder: %v", security)
	}
	if page := owner.Page("/account/two-factor").Props; page["required"] != true {
		t.Fatal("stored role whitespace stopped the policy applying to its holder")
	}
	setPolicy("access.security.mfa_roles", strings.ToUpper(ownerRole)+", unknown")
	// The owner cannot reset their own.
	var ownerID uint64
	_ = pool.QueryRow("SELECT id FROM member_users WHERE tenant_id = ? AND email = ?", tenant, "owner@example.test").Scan(&ownerID)
	owner.Send("POST", fmt.Sprintf("/admin/users/%d/two-factor/reset", ownerID), form(url.Values{}), formType, "", 303)
	_ = pool.QueryRow("SELECT COUNT(*) FROM member_users WHERE tenant_id = ? AND id = ? AND mfa_enabled_at IS NOT NULL", tenant, ownerID).Scan(&enabled)
	if enabled != 1 {
		t.Fatal("an owner reset their own two-step verification")
	}
	_ = ownerSecret

	// A1 in a tenant: a password change stored elsewhere (here directly in
	// the tenant store) ends the member's held sign-in.
	resetThrottle(t)
	tenantHeld := featuretest.New(t, app.MakeRoute(), "northwind.example.test")
	signIn(t, tenantHeld, "owner@example.test")
	if _, e := pool.Exec("UPDATE member_users SET password = password || 'x' WHERE tenant_id = ? AND id = ?", tenant, ownerID); e != nil {
		t.Fatal(e)
	}
	tenantHeld.JSON("POST", "/api/login/two-factor", map[string]any{"code": ownerCodes[1]}, 401)
	tenantHeld.JSON("GET", "/api/me", nil, 401)
}
