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
// client address). One reset lifetime serves both entry points: the login
// page's "Forgot password?" and an administrator's reset link (ADR-23 R62.1).
const (
	ResetLifetime  = 24 * time.Hour
	VerifyLifetime = 24 * time.Hour
	InviteLifetime = 7 * 24 * time.Hour
	IssueWindow    = 15 * time.Minute
	IssueLimit     = 3
)

// ErrTooManyRequests is reported only to a signed-in person asking for
// another verification email and to an administrator issuing a link;
// self-service reset requests never reveal it.
var ErrTooManyRequests = errors.New("too many emails were requested")

// ErrMailNotReady: a mail-only link was not issued because mail is not
// delivered in the realm (ADR-23 R62.4); self-service never reveals it.
var ErrMailNotReady = errors.New("account mail is not delivered here")

// ErrNotActive is returned when a reset link is asked for an account that is
// not active.
var ErrNotActive = errors.New("the account is not active")

// Delivery is how an issued link reaches its person (ADR-23 R62.4).
type Delivery int

const (
	// MailOnly emails the link when mail is delivered and issues nothing
	// otherwise; the link is never shown (self-service, imports).
	MailOnly Delivery = iota + 1
	// ShowAndMail returns the link once to the person who asked, and emails
	// it as well when mail is delivered (administrators).
	ShowAndMail
)

// Link is one account link just issued or revoked. URL carries the secret:
// it is shown once to the person who asked and never stored, logged,
// audited or forwarded (ADR-23 R62.1). It is empty for MailOnly and after a
// revoke.
type Link struct {
	UserID  uint
	Purpose string // contracts.TokenInvite or contracts.TokenReset
	URL     string
	Expires time.Time
	Mailed  bool
}

// LinkEvent is one audited link action (ADR-23 R62.5): never the token,
// its hash, the URL or a password.
type LinkEvent struct {
	Action        string // "issued", "revoked" or "redeemed"
	User          *domain.User
	Purpose       string
	Expires       time.Time
	Mailed        bool
	Entry         string // "self" or "admin", for resets
	SessionsEnded bool
}

// Links resolves where a realm's account links point and how they are
// mailed (security.Links).
type Links interface {
	// Base is the absolute prefix of purpose's page on the realm's own host
	// ("https://host/reset-password/"); errs.Unavailable when no address can
	// be resolved.
	Base(ctx context.Context, purpose string) (string, error)
	// Mail renders purpose's email around link in the reader's language.
	Mail(ctx context.Context, purpose, link string) (subject, text string)
	// Ready reports whether mail is delivered in the realm (MailReady).
	Ready(ctx context.Context) bool
}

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
	// Links resolves the address and email of invitation and reset links.
	Links Links
	// Audit records link events (ADR-23 R62.5); nil records nothing.
	Audit func(ctx context.Context, event LinkEvent)
}

func (r *Recovery) audit(ctx context.Context, event LinkEvent) {
	if r.Audit != nil {
		r.Audit(ctx, event)
	}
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
	r.sendText(ctx, to, subject, text)
}

func (r *Recovery) sendText(ctx context.Context, to, subject, text string) {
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
// Such a token is only ever issued to be mailed.
func (r *Recovery) issue(ctx context.Context, user *domain.User, purpose string, lifetime time.Duration) (string, error) {
	secret, _, err := r.issueAt(ctx, user, purpose, lifetime, true)
	return secret, err
}

// issueAt is issue that also returns the stored expiry (millisecond
// precision, as it is stored) and records whether the link is mailed
// (ADR-23 R64.3 §4).
func (r *Recovery) issueAt(ctx context.Context, user *domain.User, purpose string, lifetime time.Duration, mailed bool) (string, time.Time, error) {
	now := r.now().Truncate(time.Millisecond)
	secret, err := randomText(32)
	if err != nil {
		return "", time.Time{}, err
	}
	id, err := randomText(18)
	if err != nil {
		return "", time.Time{}, err
	}
	token := contracts.AccountToken{ID: id[:24], UserID: user.ID, Purpose: purpose, Email: user.Email, Hash: HashToken(secret), ExpiresAt: now.Add(lifetime), CreatedAt: now, Mailed: mailed}
	issued, err := r.Tokens.Issue(ctx, token, now.Add(-IssueWindow), IssueLimit)
	if err != nil {
		return "", time.Time{}, err
	}
	if !issued {
		return "", time.Time{}, ErrTooManyRequests
	}
	return secret, token.ExpiresAt, nil
}

// issueLink issues purpose's link for user, delivered as deliver: the
// address is resolved before anything is written; a MailOnly link is not
// issued while mail is not delivered (ErrMailNotReady).
func (r *Recovery) issueLink(ctx context.Context, user *domain.User, purpose string, lifetime time.Duration, deliver Delivery, entry string) (Link, error) {
	if r.Links == nil {
		return Link{}, errors.New("recovery: no link address resolver")
	}
	base, err := r.Links.Base(ctx, purpose)
	if err != nil {
		return Link{}, err
	}
	ready := r.Links.Ready(ctx)
	if deliver == MailOnly && !ready {
		return Link{}, ErrMailNotReady
	}
	secret, expires, err := r.issueAt(ctx, user, purpose, lifetime, ready)
	if err != nil {
		return Link{}, err
	}
	url := base + secret
	link := Link{UserID: user.ID, Purpose: purpose, Expires: expires, Mailed: ready}
	if ready {
		subject, text := r.Links.Mail(ctx, purpose, url)
		r.sendText(ctx, user.Email, subject, text)
	}
	if deliver == ShowAndMail {
		link.URL = url
	}
	r.audit(ctx, LinkEvent{Action: "issued", User: user, Purpose: purpose, Expires: expires, Mailed: ready, Entry: entry})
	return link, nil
}

// IssueReset issues a reset link for an active account (ADR-23 R62.4): the
// one mechanism behind "Forgot password?" (MailOnly) and an administrator's
// "Send reset link" (ShowAndMail). A newer link of either entry point
// invalidates the older ones.
func (r *Recovery) IssueReset(ctx context.Context, user *domain.User, deliver Delivery) (Link, error) {
	if !user.Active() {
		return Link{}, ErrNotActive
	}
	entry := "admin"
	if deliver == MailOnly {
		entry = "self"
	}
	return r.issueLink(ctx, user, contracts.TokenReset, ResetLifetime, deliver, entry)
}

// RequestReset is the self-service entry point: IssueReset with MailOnly
// when the address belongs to an active account. Unknown addresses,
// inactive accounts, mail not delivered and the issue limit all give the
// same answer: nil.
func (r *Recovery) RequestReset(ctx context.Context, email string) error {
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
	_, err = r.IssueReset(ctx, user, MailOnly)
	if errors.Is(err, ErrTooManyRequests) || errors.Is(err, ErrMailNotReady) {
		return nil
	}
	return err
}

// RevokeLinks withdraws user's unused links of purpose; for an invitation
// that is still pending the invited account is deleted with delete. It
// reports whether anything was withdrawn.
func (r *Recovery) RevokeLinks(ctx context.Context, user *domain.User, purpose string, remove func(context.Context, uint) error) (bool, error) {
	revoked, err := r.Tokens.Revoke(ctx, user.ID, purpose, r.now())
	if err != nil {
		return false, err
	}
	if purpose == contracts.TokenInvite {
		// The links are gone first, so no acceptance can race the delete;
		// one accepted before is seen here as an active account.
		current, err := r.Users.FindByID(ctx, user.ID)
		if errors.Is(err, contracts.ErrUserNotFound) {
			return revoked > 0, nil
		}
		if err != nil {
			return false, err
		}
		if current.Status != domain.StatusInvited {
			return false, nil
		}
		if err := remove(ctx, user.ID); err != nil {
			return false, err
		}
		r.audit(ctx, LinkEvent{Action: "revoked", User: current, Purpose: purpose})
		return true, nil
	}
	if revoked == 0 {
		return false, nil
	}
	r.audit(ctx, LinkEvent{Action: "revoked", User: user, Purpose: purpose})
	return true, nil
}

// PendingLink is an unused, unexpired link without its secret. Mailed is
// what the issuing call recorded (ADR-23 R64.3 §4).
type PendingLink struct {
	User     domain.User
	Purpose  string
	IssuedAt time.Time
	Expires  time.Time
	Mailed   bool
}

// PendingLinkLimit bounds one pending list (ADR-23 R62.2).
const PendingLinkLimit = 1000

// Pending lists the realm's pending links of purpose, oldest first: only
// links of an account still invited (invitations) or active (resets).
func (r *Recovery) Pending(ctx context.Context, purpose string, find func(context.Context, []uint) ([]domain.User, error)) ([]PendingLink, error) {
	tokens, err := r.Tokens.Pending(ctx, purpose, r.now(), PendingLinkLimit)
	if err != nil || len(tokens) == 0 {
		return nil, err
	}
	ids := make([]uint, 0, len(tokens))
	for _, token := range tokens {
		ids = append(ids, token.UserID)
	}
	users, err := find(ctx, ids)
	if err != nil {
		return nil, err
	}
	byID := make(map[uint]domain.User, len(users))
	for _, user := range users {
		byID[user.ID] = user
	}
	out := make([]PendingLink, 0, len(tokens))
	for _, token := range tokens {
		user, ok := byID[token.UserID]
		if !ok || user.Email != token.Email {
			continue
		}
		if (purpose == contracts.TokenInvite && user.Status != domain.StatusInvited) || (purpose == contracts.TokenReset && !user.Active()) {
			continue
		}
		out = append(out, PendingLink{User: user, Purpose: purpose, IssuedAt: token.CreatedAt, Expires: token.ExpiresAt, Mailed: token.Mailed})
	}
	return out, nil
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
	r.audit(ctx, LinkEvent{Action: "redeemed", User: user, Purpose: contracts.TokenReset, SessionsEnded: true})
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

// IssueInvite issues an invitation link (valid seven days) for an invited
// account, delivered as deliver. A new invitation link withdraws the
// previous ones.
func (r *Recovery) IssueInvite(ctx context.Context, user *domain.User, deliver Delivery) (Link, error) {
	if user.Status != domain.StatusInvited {
		return Link{}, ErrNotInvited
	}
	return r.issueLink(ctx, user, contracts.TokenInvite, InviteLifetime, deliver, "")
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
	r.audit(ctx, LinkEvent{Action: "redeemed", User: user, Purpose: contracts.TokenInvite})
	return user, nil
}

// RandomSecret is an unusable password for an invited account: it is hashed
// and discarded, so nobody can sign in until the invitation is accepted.
func RandomSecret() (string, error) { return randomText(32) }
