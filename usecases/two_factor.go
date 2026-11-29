package usecases

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"time"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

var (
	// ErrSecondFactorRequired: the password was right; a code is needed.
	ErrSecondFactorRequired = errors.New("a second sign-in step is required")
	ErrSecondFactorInvalid  = errors.New("the code is not valid")
	ErrTwoFactorEnabled     = contracts.ErrTwoFactorEnabled
	ErrTwoFactorDisabled    = errors.New("two-step verification is off")
	// ErrTwoFactorRequired: policy forbids turning it off.
	ErrTwoFactorRequired = errors.New("two-step verification is required")
)

// RecoveryCodes is how many codes are issued at a time.
const RecoveryCodes = 10

// Enrolment is a new authenticator secret waiting for its first code.
type Enrolment struct {
	Secret string // as typed into an authenticator
	URI    string // otpauth address for the QR code
}

// TwoFactor manages time-based codes and recovery codes. Changes to an
// account's own setup require its current password. Initial external-only setup
// may instead consume a recent verified sign-in authorization.
type TwoFactor struct {
	Enrolment contracts.EnrolmentAuthorization
	Users     contracts.UserRepository
	Passwords contracts.PasswordHasher
	Store     contracts.TwoFactors
	Secrets   contracts.Secrets
	Issuer    string
	Now       func() time.Time
}

func (f *TwoFactor) now() time.Time {
	if f.Now != nil {
		return f.Now().UTC()
	}
	return time.Now().UTC()
}

func (f *TwoFactor) reauthenticate(ctx context.Context, userID uint, password string) (*domain.User, error) {
	user, err := f.Users.FindByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !f.Passwords.Check(password, user.PasswordHash) {
		return nil, ErrInvalidCredentials
	}
	return user, nil
}

// Status reports whether it is on and how many recovery codes remain.
func (f *TwoFactor) Status(ctx context.Context, userID uint) (bool, int, error) {
	state, err := f.Store.TwoFactor(ctx, userID)
	if err != nil {
		return false, 0, err
	}
	if state.EnabledAt == nil {
		return false, 0, nil
	}
	left, err := f.Store.RecoveryCodesLeft(ctx, userID)
	return true, left, err
}

// Begin creates a secret after current-password confirmation or a single-use
// verified SSO authorization for a persisted external-only, unenrolled account.
func (f *TwoFactor) Begin(ctx context.Context, userID uint, password string) (Enrolment, error) {
	user, err := f.Users.FindByID(ctx, userID)
	if err != nil {
		return Enrolment{}, err
	}
	if !user.Active() || (!user.ExternalOnly() && !f.Passwords.Check(password, user.PasswordHash)) {
		return Enrolment{}, ErrInvalidCredentials
	}
	if user.TwoFactorAt != nil {
		return Enrolment{}, ErrTwoFactorEnabled
	}
	if user.ExternalOnly() {
		if f.Enrolment == nil || !f.Enrolment.Consume(ctx, user) {
			return Enrolment{}, ErrInvalidCredentials
		}
	}
	secret, err := domain.NewTOTPSecret()
	if err != nil {
		return Enrolment{}, err
	}
	return Enrolment{Secret: domain.TOTPSecretText(secret), URI: domain.TOTPURI(f.Issuer, user.Email, secret)}, nil
}

// Confirm turns it on once a code from the new secret is right, and returns
// recovery codes to show once.
func (f *TwoFactor) Confirm(ctx context.Context, userID uint, secretText, code string) ([]string, error) {
	secret, err := domain.ParseTOTPSecret(secretText)
	if err != nil || len(secret) < 16 {
		return nil, ErrSecondFactorInvalid
	}
	step, ok := domain.VerifyTOTP(secret, code, f.now(), 0)
	if !ok {
		return nil, ErrSecondFactorInvalid
	}
	encrypted, err := f.Secrets.Encrypt(secretText)
	if err != nil {
		return nil, err
	}
	codes, hashes, err := newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if err := f.Store.EnableTwoFactor(ctx, userID, encrypted, step, hashes, f.now()); err != nil {
		return nil, err
	}
	return codes, nil
}

// Verify checks a sign-in code: an authenticator code (each accepted once)
// or an unused recovery code. It returns "app" or "recovery".
func (f *TwoFactor) Verify(ctx context.Context, userID uint, code string) (string, error) {
	state, err := f.Store.TwoFactor(ctx, userID)
	if err != nil {
		return "", err
	}
	if state.EnabledAt == nil {
		return "", ErrTwoFactorDisabled
	}
	code = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(code), " ", ""))
	if strings.Contains(code, "-") {
		used, err := f.Store.UseRecoveryCode(ctx, userID, HashToken(code), f.now())
		if err != nil {
			return "", err
		}
		if !used {
			return "", ErrSecondFactorInvalid
		}
		return "recovery", nil
	}
	text, err := f.Secrets.Decrypt(state.Secret)
	if err != nil {
		return "", err
	}
	secret, err := domain.ParseTOTPSecret(text)
	if err != nil {
		return "", err
	}
	step, ok := domain.VerifyTOTP(secret, code, f.now(), state.LastStep)
	if !ok {
		return "", ErrSecondFactorInvalid
	}
	accepted, err := f.Store.UseTwoFactorStep(ctx, userID, step)
	if err != nil {
		return "", err
	}
	if !accepted {
		return "", ErrSecondFactorInvalid
	}
	return "app", nil
}

// NewCodes replaces the recovery codes after the password is confirmed.
func (f *TwoFactor) NewCodes(ctx context.Context, userID uint, password string) ([]string, error) {
	user, err := f.reauthenticate(ctx, userID, password)
	if err != nil {
		return nil, err
	}
	if user.TwoFactorAt == nil {
		return nil, ErrTwoFactorDisabled
	}
	codes, hashes, err := newRecoveryCodes()
	if err != nil {
		return nil, err
	}
	return codes, f.Store.ReplaceRecoveryCodes(ctx, userID, hashes, f.now())
}

// Disable turns it off after the password is confirmed, unless required.
func (f *TwoFactor) Disable(ctx context.Context, userID uint, password string, required bool) error {
	if _, err := f.reauthenticate(ctx, userID, password); err != nil {
		return err
	}
	if required {
		return ErrTwoFactorRequired
	}
	return f.Store.DisableTwoFactor(ctx, userID)
}

// Reset turns it off for an account an administrator may manage (checked
// by the caller), so its owner can enrol again.
func (f *TwoFactor) Reset(ctx context.Context, userID uint) error {
	return f.Store.DisableTwoFactor(ctx, userID)
}

const recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// newRecoveryCodes returns codes such as "k7m2p-q9xw4" and their hashes.
func newRecoveryCodes() ([]string, []string, error) {
	codes, hashes := make([]string, 0, RecoveryCodes), make([]string, 0, RecoveryCodes)
	for range RecoveryCodes {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		var b strings.Builder
		for i, v := range raw {
			if i == 5 {
				b.WriteByte('-')
			}
			b.WriteByte(recoveryAlphabet[int(v)%len(recoveryAlphabet)])
		}
		codes = append(codes, b.String())
		hashes = append(hashes, HashToken(b.String()))
	}
	return codes, hashes, nil
}
