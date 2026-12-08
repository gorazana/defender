package domain_test

import (
	"strings"
	"testing"

	"github.com/gorazana/defender/domain"
)

func TestValidPasswordMatchesTheAccessRule(t *testing.T) {
	for password, want := range map[string]bool{"short": false, "eightchr": true, strings.Repeat("a", 72): true, strings.Repeat("a", 73): false, "éééééééé": true, strings.Repeat("é", 37): false} {
		if domain.ValidPassword(password) != want {
			t.Fatalf("ValidPassword(%q) != %v", password, want)
		}
	}
}
