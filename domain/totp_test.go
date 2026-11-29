package domain

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B (SHA-1 secret "12345678901234567890"), last six digits.
func TestTOTPMatchesTheRFCVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := TOTPCode(secret, TOTPStep(time.Unix(unix, 0))); got != want {
			t.Errorf("%d: %s want %s", unix, got, want)
		}
	}
}

func TestVerifyTOTPAcceptsDriftButNeverTwice(t *testing.T) {
	secret, _ := NewTOTPSecret()
	at := time.Unix(1_800_000_000, 0)
	previous := TOTPCode(secret, TOTPStep(at)-1)
	step, ok := VerifyTOTP(secret, previous, at, 0)
	if !ok || step != TOTPStep(at)-1 {
		t.Fatal("a code from the previous step was refused")
	}
	if _, ok := VerifyTOTP(secret, previous, at, step); ok {
		t.Fatal("a used code was accepted again")
	}
	if _, ok := VerifyTOTP(secret, TOTPCode(secret, TOTPStep(at)-3), at, 0); ok {
		t.Fatal("an old code was accepted")
	}
	if _, ok := VerifyTOTP(secret, "12345", at, 0); ok {
		t.Fatal("a short code was accepted")
	}
	parsed, err := ParseTOTPSecret(strings.ToLower(TOTPSecretText(secret)))
	if err != nil || string(parsed) != string(secret) {
		t.Fatal("secret text does not round-trip")
	}
	if uri := TOTPURI("Starter", "a@example.test", secret); !strings.HasPrefix(uri, "otpauth://totp/Starter:a@example.test?") || !strings.Contains(uri, "secret="+TOTPSecretText(secret)) {
		t.Fatalf("uri = %s", uri)
	}
}
