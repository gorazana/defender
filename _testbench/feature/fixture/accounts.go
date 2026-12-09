package fixture

import (
	"net/url"
	"strings"
	"testing"

	"github.com/goravel/framework/contracts/foundation"

	"github.com/gorazana/core/http/featuretest"
)

// LinkOf reads the one-time account link of a JSON user creation, new
// invitation link or reset link response (ADR-23 R62.1).
func LinkOf(t *testing.T, body map[string]any) string {
	t.Helper()
	link, _ := body["link"].(map[string]any)
	value, _ := link["url"].(string)
	if value == "" {
		t.Fatalf("LinkOf: no link in %v", body)
	}
	return value
}

// RedeemLink completes a one-time invitation or reset link an administrator
// was shown, through Defender's own accept or reset route on host, choosing
// chosen. The browser used is discarded; sign in again with chosen
// (accounttest.SignIn). Administrators never choose another person's
// password, and no test-only route or port carries one (ADR-23 R59.4, R62).
func RedeemLink(t *testing.T, app foundation.Application, host, link, chosen string) {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("RedeemLink: %q: %v", link, err)
	}
	person := featuretest.New(t, app.MakeRoute(), host)
	person.Send("GET", parsed.Path, nil, "", "text/html", 200)
	switch {
	case strings.HasPrefix(parsed.Path, "/invitation/"):
		person.JSON("POST", parsed.Path, map[string]any{"password": chosen, "password_confirmation": chosen}, 200)
	case strings.HasPrefix(parsed.Path, "/reset-password/"):
		person.JSON("POST", "/api"+parsed.Path, map[string]any{"password": chosen, "password_confirmation": chosen}, 200)
	default:
		t.Fatalf("RedeemLink: not an account link: %q", link)
	}
}
