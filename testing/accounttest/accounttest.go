// Package accounttest signs Defender accounts in for tests that run with
// Defender as the application's identity provider (ADR-23 R59.4, R59.6):
// through Defender's own invitation, accept and sign-in routes, with the
// invitation link taken from the mail the test application's mailer
// captured (a corecontracts.MailLog transport the test installs, for
// example with browsertest.Configure). It registers nothing: no route,
// binding, config key or environment variable exists for tests.
//
// Test support only: Defender's non-test code never imports it.
package accounttest

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/core/kernel/scope"
)

// MailWait bounds how long Accept waits for the background invitation send.
var MailWait = 5 * time.Second

// Links of Defender's account emails: the token follows the path.
var (
	invitationLink = regexp.MustCompile(`/invitation/([A-Za-z0-9_-]+)`)
	resetLink      = regexp.MustCompile(`/reset-password/([A-Za-z0-9_-]+)`)
)

// Owner invites email as owner of tenant through security.Accounts in the
// tenant's entered scope, accepts the invitation through Defender's accept
// route on host choosing password, and returns a client on host signed in
// through Defender's sign-in route.
func Owner(t *testing.T, app foundation.Application, tenant scope.TenantID, host, email, password string) *featuretest.Client {
	t.Helper()
	// Links mailed to email before this invitation (another tenant's, for
	// the same address) are not this one's.
	earlier := len(links(t, app, email, invitationLink))
	ctx, release := enter(t, app, tenant)
	accounts, err := app.Make(coresecurity.AccountsBinding)
	if err != nil {
		release()
		t.Fatalf("accounttest.Owner: security.accounts: %v", err)
	}
	_, err = accounts.(coresecurity.Accounts).Invite(ctx, coresecurity.Invitation{Name: "Owner", Email: email, Owner: true})
	release()
	if err != nil {
		t.Fatalf("accounttest.Owner: invite %s: %v", email, err)
	}
	return accept(t, app, host, email, password, earlier)
}

// enter puts tenant in scope through tenancy.Tenants.Enter (Tenancy's,
// holding its operation lock, or core's default); without a tenancy.tenants
// binding only the scope is set.
func enter(t *testing.T, app foundation.Application, tenant scope.TenantID) (context.Context, func()) {
	t.Helper()
	ctx := t.Context()
	value, err := app.Make(tenancy.TenantsBinding)
	tenants, ok := value.(tenancy.Tenants)
	if err != nil || !ok || tenant == 0 {
		return scope.WithTenant(ctx, tenant), func() {}
	}
	scoped, release, err := tenants.Enter(ctx, tenant)
	if err != nil {
		t.Fatalf("accounttest: enter tenant %d: %v", tenant, err)
	}
	return scoped, release
}

// Accept accepts the pending invitation for email, found in the mail the
// application's mailer captured, through Defender's accept route on host
// choosing password, and returns a client on host signed in through
// Defender's sign-in route.
func Accept(t *testing.T, app foundation.Application, host, email, password string) *featuretest.Client {
	t.Helper()
	return accept(t, app, host, email, password, 0)
}

// accept is Accept with the invitation taken from the mails to email after
// the first earlier ones.
func accept(t *testing.T, app foundation.Application, host, email, password string, earlier int) *featuretest.Client {
	t.Helper()
	token := captured(t, app, email, invitationLink, earlier)
	client := featuretest.New(t, app.MakeRoute(), host)
	client.Status("GET", "/invitation/"+token, "text/html")
	client.JSON("POST", "/invitation/"+token, map[string]any{"password": password, "password_confirmation": password}, 200)
	return SignIn(t, app, host, email, password)
}

// SignIn signs an existing account in through Defender's own sign-in route.
func SignIn(t *testing.T, app foundation.Application, host, email, password string) *featuretest.Client {
	t.Helper()
	client := featuretest.New(t, app.MakeRoute(), host)
	// The sign-in page starts the session; a browser that is already signed
	// in is sent to its home instead (302), which serves the same purpose.
	if status := client.Status("GET", "/login", "text/html"); status != 200 && status != 302 {
		t.Fatalf("accounttest.SignIn: GET /login on %s: status %d", host, status)
	}
	client.JSON("POST", "/api/login", map[string]any{"email": email, "password": password}, 200)
	client.JSON("GET", "/api/me", nil, 200)
	return client
}

// ResetPassword chooses password for the active account email through
// Defender's own password-recovery routes on host, with the reset link taken
// from captured mail.
func ResetPassword(t *testing.T, app foundation.Application, host, email, password string) {
	t.Helper()
	client := featuretest.New(t, app.MakeRoute(), host)
	client.Status("GET", "/forgot-password", "text/html")
	earlier := len(links(t, app, email, resetLink))
	client.JSON("POST", "/api/forgot-password", map[string]any{"email": email}, 200)
	token := captured(t, app, email, resetLink, earlier)
	client.Status("GET", "/reset-password/"+token, "text/html")
	client.JSON("POST", "/api/reset-password/"+token, map[string]any{"password": password, "password_confirmation": password}, 200)
}

// captured waits for the latest mail to email carrying link, after the
// first earlier such mails, and returns its token.
func captured(t *testing.T, app foundation.Application, email string, link *regexp.Regexp, earlier int) string {
	t.Helper()
	deadline := time.Now().Add(MailWait)
	for {
		if tokens := links(t, app, email, link); len(tokens) > earlier {
			return tokens[len(tokens)-1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("accounttest: no mail to %s with a %s link was captured", email, link)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// links lists the tokens of the captured mails to email carrying link, oldest
// first.
func links(t *testing.T, app foundation.Application, email string, link *regexp.Regexp) []string {
	t.Helper()
	value, err := app.Make(corecontracts.MailerBinding)
	log, ok := value.(corecontracts.MailLog)
	if err != nil || !ok {
		t.Fatalf("accounttest: the application's mailer (%T, %v) does not capture mail; install one with browsertest.Configure or a corecontracts.MailLog transport", value, err)
	}
	var tokens []string
	for _, mail := range log.Sent() {
		if mail.To != email {
			continue
		}
		if match := link.FindStringSubmatch(mail.Text); match != nil {
			tokens = append(tokens, match[1])
		}
	}
	return tokens
}
