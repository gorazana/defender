package fixture

import (
	"testing"

	"github.com/goravel/framework/contracts/foundation"

	"github.com/gorazana/core/http/featuretest"
)

// ChooseOwnPassword is the first sign-in of an account an administrator
// created with a generated temporary password (PWD-01): it signs in on host
// with temporary and replaces it with chosen through Defender's own forced
// change. The browser used is discarded; sign in again with chosen
// (accounttest.SignIn). Administrators never choose another person's
// password, and no test-only route or port carries one (ADR-23 R59.4).
func ChooseOwnPassword(t *testing.T, app foundation.Application, host, email, temporary, chosen string) {
	t.Helper()
	if temporary == "" {
		t.Fatalf("ChooseOwnPassword: no temporary password was issued for %s", email)
	}
	person := featuretest.New(t, app.MakeRoute(), host)
	person.Send("GET", "/login", nil, "", "text/html", 200)
	person.JSON("POST", "/api/login", map[string]any{"email": email, "password": temporary}, 200)
	person.Send("GET", "/password/change", nil, "", "text/html", 200)
	person.JSON("POST", "/api/password/change", map[string]any{"password": chosen, "password_confirmation": chosen}, 200)
}
