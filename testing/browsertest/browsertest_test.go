package browsertest_test

import (
	"os"
	"strings"
	"testing"

	"github.com/gorazana/defender/testing/browsertest"
)

// The browser signs in with the values the Go seed created (ADR-23 R59.6).
func TestIdentitiesMatchTheBrowserSeed(t *testing.T) {
	data, err := os.ReadFile("../../tests/e2e/identities.ts")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"export const PASSWORD = '" + browsertest.Password + "'",
		"email: '" + browsertest.LandlordEmail + "'",
		"name: '" + browsertest.LandlordName + "'",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("tests/e2e/identities.ts lacks %q", want)
		}
	}
}
