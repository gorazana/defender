package domain_test

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/gorazana/defender/domain"
)

func TestTemporaryPasswordsFollowTheAccessRule(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		password, err := domain.GenerateTemporaryPassword(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if len(password) != domain.TemporaryPasswordLength || !domain.ValidPassword(password) {
			t.Fatalf("password %q breaks the rule", password)
		}
		for _, r := range password {
			if !strings.ContainsRune(domain.TemporaryPasswordAlphabet, r) || strings.ContainsRune("0O1lI", r) {
				t.Fatalf("password %q holds ambiguous %q", password, r)
			}
		}
		if !strings.ContainsAny(password, "ABCDEFGHJKLMNPQRSTUVWXYZ") || !strings.ContainsAny(password, "abcdefghijkmnopqrstuvwxyz") || !strings.ContainsAny(password, "23456789") {
			t.Fatalf("password %q lacks a character class", password)
		}
		if seen[password] {
			t.Fatalf("password %q repeated", password)
		}
		seen[password] = true
	}
}

func TestTemporaryPasswordUsesTheInjectedSource(t *testing.T) {
	source := bytes.Repeat([]byte{0, 24, 49, 255, 3, 30, 52}, 32)
	a, err := domain.GenerateTemporaryPassword(bytes.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := domain.GenerateTemporaryPassword(bytes.NewReader(source))
	if a != b {
		t.Fatalf("same source, different passwords: %q %q", a, b)
	}
	if _, err := domain.GenerateTemporaryPassword(bytes.NewReader(nil)); err == nil {
		t.Fatal("an exhausted source produced a password")
	}
	if _, err := domain.GenerateTemporaryPassword(bytes.NewReader(bytes.Repeat([]byte{0}, 4096))); err == nil {
		t.Fatal("a single-class password was accepted")
	}
}

func TestValidPasswordMatchesTheAccessRule(t *testing.T) {
	for password, want := range map[string]bool{"short": false, "eightchr": true, strings.Repeat("a", 72): true, strings.Repeat("a", 73): false, "éééééééé": true, strings.Repeat("é", 37): false} {
		if domain.ValidPassword(password) != want {
			t.Fatalf("ValidPassword(%q) != %v", password, want)
		}
	}
}
