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
	"github.com/gorazana/core/http/featuretest"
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

// Seed creates the installation operator through Defender's own
// first-operator command and chooses its password through Defender's reset
// route; when Tenancy created the browser tenant, it accepts that tenant's
// pending owner invitation through accounttest.Accept. It signs nobody in:
// the browser does.
func Seed(t *testing.T, app foundation.Application) {
	t.Helper()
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
	if featuretest.ModuleInstalled(app, "tenancy") {
		accounttest.Accept(t, app, featuretest.BrowserTenantHost, featuretest.BrowserOwnerEmail, Password)
	}
}

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
