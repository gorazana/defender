package domain

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Time-based one-time passwords (RFC 6238) as authenticator apps expect
// them: HMAC-SHA1, 30-second steps, six digits.
const (
	TOTPPeriod = 30
	TOTPDigits = 6
	// TOTPSkew accepts the previous and next step for clock drift.
	TOTPSkew = 1
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random 160-bit secret.
func NewTOTPSecret() ([]byte, error) {
	secret := make([]byte, 20)
	_, err := rand.Read(secret)
	return secret, err
}

// TOTPSecretText is the secret as people type it into an authenticator.
func TOTPSecretText(secret []byte) string { return totpEncoding.EncodeToString(secret) }

// ParseTOTPSecret reads TOTPSecretText.
func ParseTOTPSecret(text string) ([]byte, error) {
	return totpEncoding.DecodeString(strings.ToUpper(strings.ReplaceAll(text, " ", "")))
}

// TOTPStep is the time step containing at.
func TOTPStep(at time.Time) int64 { return at.Unix() / TOTPPeriod }

// TOTPCode is the code for one step.
func TOTPCode(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1_000_000)
}

// VerifyTOTP checks a code against the steps around at, accepting only a
// step later than lastStep so a code is never accepted twice. It returns the
// matched step.
func VerifyTOTP(secret []byte, code string, at time.Time, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != TOTPDigits {
		return 0, false
	}
	now := TOTPStep(at)
	for step := now - TOTPSkew; step <= now+TOTPSkew; step++ {
		if step <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(TOTPCode(secret, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// TOTPURI is the otpauth address shown as a QR code for enrolment.
func TOTPURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	query := url.Values{"secret": {TOTPSecretText(secret)}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {fmt.Sprint(TOTPDigits)}, "period": {fmt.Sprint(TOTPPeriod)}}
	return "otpauth://totp/" + label + "?" + query.Encode()
}
