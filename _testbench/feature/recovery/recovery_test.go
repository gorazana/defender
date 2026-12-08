package recovery_test

import (
	"fmt"
	"github.com/gorazana/core/kernel/scope"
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
	"github.com/gorazana/defender/testing/accounttest"
	"github.com/gorazana/defender/usecases"
)

const (
	password    = "Synthetic-recovery-fixture-517!"
	newPassword = "Another-synthetic-recovery-604!"
	formType    = "application/x-www-form-urlencoded"
)

func form(values url.Values) *strings.Reader { return strings.NewReader(values.Encode()) }

var linkPattern = regexp.MustCompile(`https?://\S+`)

// mails waits for the background sender and returns the emails to an address.
func mails(t *testing.T, to string, want int) []corecontracts.SentMail {
	t.Helper()
	log, err := facades.Resolve[corecontracts.Mailer](corecontracts.MailerBinding)
	if err != nil {
		t.Fatal(err)
	}
	var found []corecontracts.SentMail
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		found = nil
		for _, m := range log.(corecontracts.MailLog).Sent() {
			// The owner's invitation (accounttest.Owner) is not recovery mail.
			if m.To == to && !strings.Contains(m.Text, "/invitation/") {
				found = append(found, m)
			}
		}
		if len(found) >= want {
			break
		}
	}
	if len(found) != want {
		t.Fatalf("emails to %s = %d, want %d: %v", to, len(found), want, found)
	}
	return found
}

func link(t *testing.T, m corecontracts.SentMail) string {
	t.Helper()
	found := linkPattern.FindString(m.Text)
	if found == "" {
		t.Fatalf("no link in %q", m.Text)
	}
	return found
}

func path(t *testing.T, raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Path
}

// M-ACCOUNTS ACC-01: password reset and email verification in both realms,
// anti-enumeration (SEC-015) and the in-app expired-form notice (MAINT-013).
func TestRecoveryAndVerification(t *testing.T) {
	config := facades.Config()
	directory := t.TempDir()
	for key, value := range map[string]any{
		"labels.product": "", "database.default": "sqlite", "database.connections.sqlite.database": filepath.Join(directory, "landlord.sqlite"),
		"session.default": "file", "session.files": filepath.Join(directory, "sessions"), "session.gc_interval": -1,
		"hashing.bcrypt.rounds": 4, "AUTH_SEED_EMAIL": "platform@example.test", "AUTH_SEED_PASSWORD": password, "AUTH_SEED_NAME": "Platform operator",
		"TENANT_SHARED_CONNECTION": "sqlite", "TENANT_LOCK_DIRECTORY": filepath.Join(directory, "locks"), "TENANT_SQLITE_DATABASES": 0,
		"filesystems.disks.local.root": filepath.Join(directory, "disk"), "DOCUMENTATION_BACKGROUND": false,
		"AUTH_REGISTRATION_ENABLED": true, "app.url": "https://platform.example.test",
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

	// Platform: an unknown address and a known one get the same answer.
	visitor := featuretest.New(t, app.MakeRoute(), "localhost")
	if page := visitor.Page("/forgot-password"); page.Component != "access/auth/ForgotPassword" {
		t.Fatalf("forgot page = %s", page.Component)
	}
	answers := []string{}
	for _, email := range []string{"nobody@example.test", "platform@example.test"} {
		visitor.Send("POST", "/forgot-password", form(url.Values{"email": {email}}), formType, "", 303)
		answers = append(answers, visitor.Last.Get("Location"))
		notice := visitor.Page("/login").Props["notice"].(map[string]any)
		answers = append(answers, notice["message"].(string))
	}
	if answers[0] != answers[2] || answers[1] != answers[3] || answers[0] != "/login" {
		t.Fatalf("answers differ: %v", answers)
	}
	reset := mails(t, "platform@example.test", 1)[0]
	resetLink := link(t, reset)
	if !strings.HasPrefix(resetLink, "https://platform.example.test/reset-password/") || !strings.Contains(reset.Subject, "Reset") {
		t.Fatalf("reset email = %+v", reset)
	}
	mails(t, "nobody@example.test", 0)
	var stored string
	_ = pool.QueryRow("SELECT token_hash FROM account_tokens WHERE purpose = 'reset'").Scan(&stored)
	if stored == "" || strings.Contains(resetLink, stored) {
		t.Fatal("the token is not stored hashed")
	}

	// The link works once, with a valid new password.
	resetPath := path(t, resetLink)
	if page := visitor.Page(resetPath); page.Props["valid"] != true {
		t.Fatalf("reset page = %v", page.Props)
	}
	visitor.Send("POST", resetPath, form(url.Values{"password": {newPassword}, "password_confirmation": {"different"}}), formType, "", 303)
	if errs := visitor.Page(resetPath).Props["errors"].(map[string]any); errs["password_confirmation"] == nil {
		t.Fatalf("mismatch accepted: %v", errs)
	}
	visitor.Send("POST", resetPath, form(url.Values{"password": {newPassword}, "password_confirmation": {newPassword}}), formType, "", 303)
	if visitor.Last.Get("Location") != "/login" {
		t.Fatalf("after reset: %s", visitor.Last.Get("Location"))
	}
	visitor.Send("POST", resetPath, form(url.Values{"password": {"Third-synthetic-pass-71!"}, "password_confirmation": {"Third-synthetic-pass-71!"}}), formType, "", 303)
	if visitor.Last.Get("Location") != "/forgot-password" {
		t.Fatal("a used link was accepted again")
	}
	if page := visitor.Page(resetPath); page.Props["valid"] != false {
		t.Fatal("a used link is still offered")
	}
	visitor.JSON("POST", "/api/login", map[string]any{"email": "platform@example.test", "password": password}, 401)
	platform := accounttest.SignIn(t, app, "localhost", "platform@example.test", newPassword)
	security := platform.Page("/account").Props["security"].(map[string]any)
	if security["email_verified"] != true || security["password_changed_at"] == "" {
		t.Fatalf("after reset the overview = %v", security)
	}

	// At most three reset emails per person in fifteen minutes; the answer
	// does not change.
	for range 4 {
		visitor.Send("POST", "/forgot-password", form(url.Values{"email": {"platform@example.test"}}), formType, "", 303)
	}
	mails(t, "platform@example.test", usecases.IssueLimit)

	// Tenant: links use the tenant's own host and never work elsewhere.
	tenant := featuretest.ID(platform.JSON("POST", "/api/admin/tenants", map[string]any{"name": "Northwind", "slug": "northwind"}, 201)["tenant"])
	platform.JSON("POST", fmt.Sprintf("/api/admin/tenants/%d/domains", tenant), map[string]any{"host": "northwind.example.test"}, 204)
	if err := app.MakeArtisan().Call(fmt.Sprintf("tenant:migrate --tenant=%d", tenant)); err != nil {
		t.Fatal(err)
	}
	// The owner is invited through security.Accounts and accepts on the
	// tenant's host (ADR-23 R43, R59.4). Accepting the emailed link verifies
	// the address; the verification below starts from an unverified one.
	accounttest.Owner(t, app, scope.TenantID(tenant), "northwind.example.test", "owner@example.test", password)
	if _, err := pool.Exec("UPDATE member_users SET email_verified_at = NULL WHERE tenant_id = ? AND email = ?", tenant, "owner@example.test"); err != nil {
		t.Fatal(err)
	}
	member := featuretest.New(t, app.MakeRoute(), "northwind.example.test")
	member.Send("GET", "/forgot-password", nil, "", "text/html", 200)
	member.Send("POST", "/forgot-password", form(url.Values{"email": {"owner@example.test"}}), formType, "", 303)
	memberLink := link(t, mails(t, "owner@example.test", 1)[0])
	if !strings.HasPrefix(memberLink, "http://northwind.example.test/reset-password/") {
		t.Fatalf("tenant link = %s", memberLink)
	}
	if page := visitor.Page(path(t, memberLink)); page.Props["valid"] != false {
		t.Fatal("a tenant link works on the platform host")
	}
	var tenantTokens int
	_ = pool.QueryRow("SELECT COUNT(*) FROM member_account_tokens WHERE tenant_id = ? AND purpose = 'reset'", tenant).Scan(&tenantTokens)
	if tenantTokens != 1 {
		t.Fatalf("tenant tokens = %d", tenantTokens)
	}

	// Verification for a signed-in member.
	member = accounttest.SignIn(t, app, "northwind.example.test", "owner@example.test", password)
	security = member.Page("/account").Props["security"].(map[string]any)
	if security["email_verified"] != false || security["verification_url"] != "/account/verification" {
		t.Fatalf("member overview = %v", security)
	}
	member.Send("POST", "/account/verification", form(url.Values{}), formType, "", 303)
	verifyLink := link(t, mails(t, "owner@example.test", 2)[1])
	if !strings.HasPrefix(verifyLink, "http://northwind.example.test/verify-email/") {
		t.Fatalf("verify link = %s", verifyLink)
	}
	member.Send("GET", path(t, verifyLink), nil, "", "text/html", 303)
	if member.Last.Get("Location") != "/account" {
		t.Fatalf("after verifying: %s", member.Last.Get("Location"))
	}
	if security = member.Page("/account").Props["security"].(map[string]any); security["email_verified"] != true || security["verification_url"] != nil {
		t.Fatalf("after verifying the overview = %v", security)
	}
	member.Send("GET", path(t, verifyLink), nil, "", "text/html", 303)
	if message := member.Page("/account").Props["message"]; !strings.Contains(fmt.Sprint(message), "invalid or has expired") {
		t.Fatalf("a used verification link = %v", message)
	}

	// SEC-015: registering a new address and a registered one look the same;
	// the owner of the registered one is told by email.
	stranger := featuretest.New(t, app.MakeRoute(), "northwind.example.test")
	stranger.Send("GET", "/register", nil, "", "text/html", 200)
	results := []string{}
	for _, email := range []string{"newcomer@example.test", "owner@example.test"} {
		stranger.Send("POST", "/register", form(url.Values{"name": {"Someone"}, "email": {email}, "password": {password}, "password_confirmation": {password}}), formType, "", 303)
		results = append(results, stranger.Last.Get("Location"), stranger.Page("/login").Props["notice"].(map[string]any)["message"].(string))
	}
	if results[0] != results[2] || results[1] != results[3] {
		t.Fatalf("registration answers differ: %v", results)
	}
	if welcome := mails(t, "newcomer@example.test", 1)[0]; !strings.Contains(link(t, welcome), "/verify-email/") {
		t.Fatalf("newcomer email = %+v", welcome)
	}
	if notice := mails(t, "owner@example.test", 3)[2]; !strings.HasSuffix(link(t, notice), "/forgot-password") {
		t.Fatalf("owner notice = %+v", notice)
	}
	// The JSON API answers the same way.
	api := featuretest.New(t, app.MakeRoute(), "northwind.example.test")
	api.Send("GET", "/login", nil, "", "text/html", 200)
	first := api.JSON("POST", "/api/register", map[string]any{"name": "Someone", "email": "another@example.test", "password": password, "password_confirmation": password}, 200)
	second := api.JSON("POST", "/api/register", map[string]any{"name": "Someone", "email": "owner@example.test", "password": password, "password_confirmation": password}, 200)
	if fmt.Sprint(first) != fmt.Sprint(second) {
		t.Fatalf("API answers differ: %v / %v", first, second)
	}

	// MAINT-013: an in-app visit with an expired form returns to the page
	// with a notice instead of an error screen.
	member.Headers["X-Inertia"] = "true"
	member.Headers["Referer"] = "http://northwind.example.test/account"
	token := member.Token
	member.Token = "expired"
	member.Send("POST", "/account/password", form(url.Values{"current_password": {password}, "password": {newPassword}, "password_confirmation": {newPassword}}), formType, "", 303)
	if member.Last.Get("Location") != "/account" {
		t.Fatalf("expired form went to %s", member.Last.Get("Location"))
	}
	delete(member.Headers, "X-Inertia")
	member.Token = token
	if notice := member.Page("/account").Props["notice"].(map[string]any); notice["tone"] != "warning" {
		t.Fatalf("expired notice = %v", notice)
	}
	member.JSON("POST", "/api/login", map[string]any{"email": "owner@example.test", "password": password}, 200)
}
