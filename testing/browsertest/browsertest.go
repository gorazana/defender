// Package browsertest is Defender's browser test support for the generated
// application (ADR-23 R59.6): the generated tests/browser/packages_test.go
// lists Configure and Seed, and Defender's tests/e2e/sessions.setup.ts
// signs the seeded accounts in through the real sign-in form.
//
// Test support only: Defender's non-test code never imports it.
package browsertest

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"sync"
	"testing"

	"github.com/goravel/framework/contracts/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	coretenancy "github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/http/featuretest"
	"github.com/gorazana/defender/internal/realm"
	"github.com/gorazana/defender/testing/accounttest"
)

// The installation operator the browser signs in as (tests/e2e/identities.ts
// carries the same values). Synthetic, for test hosts only.
const (
	LandlordEmail = "browser@example.test"
	LandlordName  = "Browser Operator"
	Password      = "Browser-fixture-only-731!"
)

// LandlordHost is the installation host of the browser fixture.
const LandlordHost = "127.0.0.1"

// Mail keeps every email the application sends, for accounttest to read the
// invitation and reset links from (corecontracts.MailLog).
type Mail struct {
	mu   sync.Mutex
	sent []corecontracts.SentMail
}

var (
	_ corecontracts.Mailer  = (*Mail)(nil)
	_ corecontracts.MailLog = (*Mail)(nil)
)

func (m *Mail) Send(_ context.Context, to, subject, text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, corecontracts.SentMail{To: to, Subject: subject, Text: text})
	return nil
}

func (m *Mail) Sent() []corecontracts.SentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]corecontracts.SentMail(nil), m.sent...)
}

// Configure installs the test mail capture: the created application's
// mailer keeps what it sends instead of delivering it.
func Configure(b foundation.ApplicationBuilder) foundation.ApplicationBuilder {
	return capturing{ApplicationBuilder: b}
}

type capturing struct{ foundation.ApplicationBuilder }

func (c capturing) Create() foundation.Application {
	app := c.ApplicationBuilder.Create()
	app.Instance(corecontracts.MailerBinding, &Mail{})
	return app
}

// Seed prepares the browser fixture's accounts (ADR-23 R59.6, R63.1). It
// signs nobody in: the browser does.
//
//   - The application serves an installation realm (Defender with Tenancy):
//     it creates the installation operator through Defender's own
//     first-account command and chooses its password through Defender's
//     reset route, then accepts the browser tenant's pending owner
//     invitation through accounttest.Accept.
//   - It does not (Defender alone, core's default tenants): it creates no
//     operator. It invites the owner of the one tenant through
//     security.accounts in that tenant's entered scope and accepts the
//     invitation on LandlordHost, which reaches the same tenant.
func Seed(t *testing.T, app foundation.Application) {
	t.Helper()
	served, err := realm.InstallationServed(app)
	if err != nil {
		t.Fatalf("browsertest: installation realm: %v", err)
	}
	if !served {
		inviteSingleOwner(t, app)
		accounttest.Accept(t, app, LandlordHost, featuretest.BrowserOwnerEmail, Password)
		return
	}
	t.Setenv("AUTH_SEED_EMAIL", LandlordEmail)
	t.Setenv("AUTH_SEED_NAME", LandlordName)
	// The command needs a password; it is random and replaced at once
	// through the reset route, so the browser password never reaches a
	// command, a port or the environment.
	initial, err := randomPassword()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_SEED_PASSWORD", initial)
	if err := app.MakeArtisan().Call("db:seed --seeder=AccessUserSeeder"); err != nil {
		t.Fatalf("browsertest: first operator: %v", err)
	}
	accounttest.ResetPassword(t, app, LandlordHost, LandlordEmail, Password)
	accounttest.Accept(t, app, featuretest.BrowserTenantHost, featuretest.BrowserOwnerEmail, Password)
}

// inviteSingleOwner invites featuretest.BrowserOwnerEmail as owner of the
// one tenant of core's default tenants, in its entered scope.
func inviteSingleOwner(t *testing.T, app foundation.Application) {
	t.Helper()
	value, err := app.Make(coretenancy.TenantsBinding)
	tenants, ok := value.(coretenancy.Tenants)
	if err != nil || !ok {
		t.Fatalf("browsertest: tenancy.tenants: %T, %v", value, err)
	}
	id, _, err := tenants.Single(t.Context())
	if err != nil {
		t.Fatalf("browsertest: the one tenant: %v", err)
	}
	scoped, release, err := tenants.Enter(t.Context(), id)
	if err != nil {
		t.Fatalf("browsertest: enter tenant %d: %v", id, err)
	}
	defer release()
	value, err = app.Make(coresecurity.AccountsBinding)
	accounts, ok := value.(coresecurity.Accounts)
	if err != nil || !ok {
		t.Fatalf("browsertest: security.accounts: %T, %v", value, err)
	}
	if _, err := accounts.Invite(scoped, coresecurity.Invitation{Name: "Owner", Email: featuretest.BrowserOwnerEmail, Owner: true}); err != nil {
		t.Fatalf("browsertest: invite the owner: %v", err)
	}
}

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
