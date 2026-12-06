package usecases

import (
	"context"
	"strings"
	"testing"

	"github.com/gorazana/defender/contracts"
)

func TestExternalFirstLinkRules(t *testing.T) {
	policy := contracts.ExternalProviderPolicy{ProviderID: "acme", AllowedDomains: []string{"example.test"}}
	for _, tc := range []struct {
		email          string
		verified, want bool
	}{
		{"person@example.test", true, true}, {"person@other.test", true, false}, {"person@example.test", false, false}, {"person@example.test.evil.test", true, false}, {"Person <person@example.test>", true, false},
	} {
		if got := ValidExternalFirstLink(contracts.VerifiedExternalIdentity{Email: tc.email, EmailVerified: tc.verified}, policy); got != tc.want {
			t.Errorf("%s verified=%v: %v", tc.email, tc.verified, got)
		}
	}
	if _, err := ValidateExternal(context.Background(), contracts.VerifiedExternalIdentity{Subject: "subject"}, contracts.ExternalProviderPolicy{ProviderID: "acme", CreateAccounts: true, DefaultRoleID: 1}); err == nil {
		t.Fatal("platform JIT accepted")
	}
}

func TestExternalUnicodeLabel(t *testing.T) {
	for _, size := range []int{101, 120, 121} {
		_, err := ValidateExternal(context.Background(), contracts.VerifiedExternalIdentity{Subject: "subject"}, contracts.ExternalProviderPolicy{ProviderID: "idp", ProviderLabel: strings.Repeat("é", size)})
		if (err == nil) != (size <= 120) {
			t.Fatalf("label %d runes: %v", size, err)
		}
	}
}
