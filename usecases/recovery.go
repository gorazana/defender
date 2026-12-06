package usecases

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// Token lifetimes and the per-person issue limit (routes also throttle by
// client address).
const (
	ResetLifetime  = time.Hour
	VerifyLifetime = 24 * time.Hour
	InviteLifetime = 7 * 24 * time.Hour
	IssueWindow    = 15 * time.Minute
	IssueLimit     = 3
)

// ErrTooManyRequests is reported only to a signed-in person asking for
// another verification email; reset requests never reveal it.
var ErrTooManyRequests = errors.New("too many emails were requested")

// Compose renders an email around a link token in the reader's language.
type Compose func(token string) (subject, text string)

// Recovery sends and redeems single-use account links: password reset and
// email verification. Answers never reveal whether an address has an
// account; emails are sent in the background so timing does not either.
type Recovery struct {
	Users     contracts.UserRepository
	Passwords contracts.PasswordHasher
	// Tokens also redeems reset and invitation links, with their account
	// writes, in one transaction (PERF-F13).
	Tokens contracts.AccountTokens
	Mail   contracts.AccountMail
	Now    func() time.Time
	// Sent is called after each background send (tests, logs).
	Sent func(err error)
	// Detach converts the caller's context before the background send,
	// which outlives the request (the provider installs
	// requestcontext.Detach so the send never reads Gin's pooled context).
	Detach func(context.Context) context.Context
}

func (r *Recovery) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// HashToken is the stored form of a link token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomText(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SendTimeout bounds one background account email; SendConcurrency bounds
// how many are in flight per process, so a slow mail server cannot pile up
// goroutines (PERF-F13, PA-22). A send that finds every slot taken waits in
// its own goroutine; the request never waits.
const (
	SendTimeout     = 30 * time.Second
	SendConcurrency = 16
)

var sendSlots = make(chan struct{}, SendConcurrency)

func (r *Recovery) send(ctx context.Context, to string, compose Compose, token string) {
	subject, text := compose(token)
	if r.Detach != nil {
		ctx = r.Detach(ctx)
	}
	background := context.WithoutCancel(ctx)
	go func() {
		bounded, cancel := context.WithTimeout(background, SendTimeout)
		defer cancel()
		var err error
		select {
		case sendSlots <- struct{}{}:
			err = r.Mail.Send(bounded, to, subject, text)
			<-sendSlots
		case <-bounded.Done():
			err = bounded.Err()
		}
		if r.Sent != nil {
			r.Sent(err)
		}
	}()
}

// issue stores a new token for the person unless the issue limit is
// reached; the store checks the limit and inserts in one serialized step.
func (r *Recovery) issue(ctx context.Context, user *domain.User, purpose string, lifetime time.Duration) (string, error) {
	now := r.now()
	secret, err := randomText(32)
	if err != nil {
		return "", err
	}
	id, err := randomText(18)
	if err != nil {
		return "", err
	}
	token := contracts.AccountToken{ID: id[:24], UserID: user.ID, Purpose: purpose, Email: user.Email, Hash: HashToken(secret), ExpiresAt: now.Add(lifetime), CreatedAt: now}
	issued, err := r.Tokens.Issue(ctx, token, now.Add(-IssueWindow), IssueLimit)
	if err != nil {
		return "", err
	}
	if !issued {
		return "", ErrTooManyRequests
	}
	return secret, nil
}

// RequestReset emails a reset link when the address belongs to an active
// account. Unknown addresses, deactivated accounts and the issue limit all
// give the same answer: nil.
func (r *Recovery) RequestReset(ctx context.Context, email string, compose Compose) error {
	user, err := r.Users.FindByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if errors.Is(err, contracts.ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !user.Active() {
		return nil
	}
	secret, err := r.issue(ctx, user, contracts.TokenReset, ResetLifetime)
	if errors.Is(err, ErrTooManyRequests) {
		return nil
	}
	if err != nil {
		return err
	}
	r.send(ctx, user.Email, compose, secret)
	return nil
}

// CheckReset reports whether a reset link can still be used.
func (r *Recovery) CheckReset(ctx context.Context, token string) error {
	_, err := r.Tokens.Find(ctx, contracts.TokenReset, HashToken(token), r.now())
	return err
}

// Reset sets a new password with a reset link, once. The address is then
// known to work, so it counts as verified. Changing the password revokes
// every session of the account.
func (r *Recovery) Reset(ctx context.Context, token, password string) (*domain.User, error) {
	now := r.now()
	record, err := r.Tokens.Find(ctx, contracts.TokenReset, HashToken(token), now)
	if err != nil {
		return nil, err
	}
	user, err := r.Users.FindByID(ctx, record.UserID)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return nil, contracts.ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	if !user.Active() || user.Email != record.Email {
		return nil, contracts.ErrTokenInvalid
	}
	hash, err := r.Passwords.Make(password)
	if err != nil {
		return nil, err
	}
	// One transaction (PERF-F13): a failed write leaves the link usable.
	redeemed, err := r.Tokens.Redeem(ctx, contracts.Redemption{TokenID: record.ID, UserID: user.ID, Email: record.Email, PasswordHash: hash, Now: now})
	if err != nil {
		return nil, err
	}
	if !redeemed {
		return nil, contracts.ErrTokenInvalid
	}
	return user, nil
}

// SendVerification emails a verification link to a signed-in person.
func (r *Recovery) SendVerification(ctx context.Context, user *domain.User, compose Compose) error {
	if user.EmailVerifiedAt != nil {
		return nil
	}
	secret, err := r.issue(ctx, user, contracts.TokenVerify, VerifyLifetime)
	if err != nil {
		return err
	}
	r.send(ctx, user.Email, compose, secret)
	return nil
}

// Verify confirms an address with a verification link, once, and only
// while the account still has that address.
func (r *Recovery) Verify(ctx context.Context, token string) (*domain.User, error) {
	now := r.now()
	record, err := r.Tokens.Find(ctx, contracts.TokenVerify, HashToken(token), now)
	if err != nil {
		return nil, err
	}
	used, err := r.Tokens.Use(ctx, record.ID, now)
	if err != nil {
		return nil, err
	}
	if !used {
		return nil, contracts.ErrTokenInvalid
	}
	verified, err := r.Tokens.MarkEmailVerified(ctx, record.UserID, record.Email, now)
	if err != nil {
		return nil, err
	}
	if !verified {
		return nil, contracts.ErrTokenInvalid
	}
	return r.Users.FindByID(ctx, record.UserID)
}

// Registration outcome for the address owner: an account was created and
// needs verifying, or the address already had one.
type Registration struct {
	User    *domain.User // nil when the address was already registered
	Created bool
}

// Register creates an account and emails a verification link, or, when the
// address already has an account, emails its owner instead. The caller
// answers both the same way (SEC-015).
func (r *Recovery) Register(ctx context.Context, register *Register, input RegisterInput, verify Compose, existing Compose) (Registration, error) {
	user, err := register.Execute(ctx, input)
	if errors.Is(err, ErrEmailAlreadyRegistered) {
		owner, err := r.Users.FindByEmail(ctx, strings.ToLower(strings.TrimSpace(input.Email)))
		if err != nil {
			return Registration{}, err
		}
		// The issue limit also bounds these notices for one address.
		if _, err := r.issue(ctx, owner, contracts.TokenNotice, 0); err == nil && owner.Active() {
			r.send(ctx, owner.Email, existing, "")
		} else if err != nil && !errors.Is(err, ErrTooManyRequests) {
			return Registration{}, err
		}
		return Registration{}, nil
	}
	if err != nil {
		return Registration{}, err
	}
	if err := r.SendVerification(ctx, user, verify); err != nil && !errors.Is(err, ErrTooManyRequests) {
		return Registration{}, err
	}
	return Registration{User: user, Created: true}, nil
}

// ErrNotInvited is returned when an invitation is sent to an account that
// is no longer waiting for one.
var ErrNotInvited = errors.New("the account is not waiting for an invitation")

// Invite emails an invitation link (valid seven days) to an invited account.
// A new invitation withdraws the previous one.
func (r *Recovery) Invite(ctx context.Context, user *domain.User, compose Compose) error {
	if user.Status != domain.StatusInvited {
		return ErrNotInvited
	}
	secret, err := r.issue(ctx, user, contracts.TokenInvite, InviteLifetime)
	if err != nil {
		return err
	}
	r.send(ctx, user.Email, compose, secret)
	return nil
}

// Invitation returns the invited account for a usable invitation link.
func (r *Recovery) Invitation(ctx context.Context, token string) (*domain.User, error) {
	record, err := r.Tokens.Find(ctx, contracts.TokenInvite, HashToken(token), r.now())
	if err != nil {
		return nil, err
	}
	user, err := r.Users.FindByID(ctx, record.UserID)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return nil, contracts.ErrTokenInvalid
	}
	if err != nil {
		return nil, err
	}
	if user.Status != domain.StatusInvited || user.Email != record.Email {
		return nil, contracts.ErrTokenInvalid
	}
	return user, nil
}

// Accept sets the invited person's password, activates the account and
// marks the address verified, once.
func (r *Recovery) Accept(ctx context.Context, token, password string) (*domain.User, error) {
	user, err := r.Invitation(ctx, token)
	if err != nil {
		return nil, err
	}
	now := r.now()
	record, err := r.Tokens.Find(ctx, contracts.TokenInvite, HashToken(token), now)
	if err != nil {
		return nil, err
	}
	hash, err := r.Passwords.Make(password)
	if err != nil {
		return nil, err
	}
	// One transaction (PERF-F13, PA-22): before, the token was used first and
	// a failed account write left an invited person locked out.
	redeemed, err := r.Tokens.Redeem(ctx, contracts.Redemption{TokenID: record.ID, UserID: user.ID, Email: record.Email, PasswordHash: hash, Activate: true, Now: now})
	if err != nil {
		return nil, err
	}
	if !redeemed {
		return nil, contracts.ErrTokenInvalid
	}
	user.Status = domain.StatusActive
	return user, nil
}

// RandomSecret is an unusable password for an invited account: it is hashed
// and discarded, so nobody can sign in until the invitation is accepted.
func RandomSecret() (string, error) { return randomText(32) }
