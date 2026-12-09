package contracts

import (
	"context"
	"errors"
	"github.com/gorazana/defender/domain"
	"time"
)

const (
	UserDirectoryBinding        = "access.user_directory"
	RoleRepositoryBinding       = "access.role_repository"
	PermissionRepositoryBinding = "access.permission_repository"
)

var ErrRoleNotFound = errors.New("role not found")
var ErrPermissionNotFound = errors.New("permission not found")

// User directory sort keys. Adapters translate them to whitelisted SQL.
const (
	SortName        = "name"
	SortNameDesc    = "-name"
	SortEmail       = "email"
	SortLastActive  = "last_active"
	SortNewest      = "newest"
	DefaultUserSort = SortName
)

// UserQuery filters and orders the administration user directory.
type UserQuery struct {
	Search string
	RoleID uint
	// Status is "active", "inactive" or empty for every account.
	Status  string
	Sort    string
	Page    int
	PerPage int
}

type UserPage struct {
	Users []domain.User
	Total int64
}

// UserAccess lists the complete role and direct-permission assignments for a user.
type UserAccess struct {
	RoleIDs       []uint
	PermissionIDs []uint
}

// UserDirectory is the administration port for user accounts. Returned users
// include their roles and direct permissions, with role permissions loaded.
type UserDirectory interface {
	Search(ctx context.Context, query UserQuery) (UserPage, error)
	Get(ctx context.Context, id uint) (*domain.User, error)
	// GetMany loads the listed accounts with their grants in one batch; ids
	// that do not exist are omitted.
	GetMany(ctx context.Context, ids []uint) ([]domain.User, error)
	EmailTaken(ctx context.Context, email string, exceptID uint) (bool, error)
	CreateWithAccess(ctx context.Context, user *domain.User, access UserAccess) error
	// UpdateWithAccess saves name, email and audit fields and replaces access.
	UpdateWithAccess(ctx context.Context, user *domain.User, access UserAccess) error
	// UpdatePassword stores a new hash and ends every signed-in session of
	// the account.
	UpdatePassword(ctx context.Context, id uint, hash string, updatedBy uint) error
	Delete(ctx context.Context, id uint) error
	Count(ctx context.Context) (int64, error)
	Recent(ctx context.Context, limit int) ([]domain.User, error)
	// SetStatus changes the status of every listed account.
	SetStatus(ctx context.Context, ids []uint, status string, updatedBy uint) error
	// AddRole assigns one role to every listed account, keeping existing access.
	AddRole(ctx context.Context, ids []uint, roleID uint) error
}

// SignIns records successful sign-ins for the directory's "last active" column.
type SignIns interface {
	RecordSignIn(ctx context.Context, id uint, at time.Time) error
}

// PasswordRehasher is an optional UserRepository capability: after a
// successful sign-in it replaces a stored hash made under an older hashing
// configuration. It swaps only the hash, and only while it still equals
// current; password_changed_at is untouched (the password did not change).
// The credential stamp derives from the hash, so the account's other signed-in
// sessions end (EndedRehashed); the signing-in browser is stamped afterwards.
type PasswordRehasher interface {
	RehashPassword(ctx context.Context, id uint, current, replacement string) error
}

// RoleSummary adds the number of assigned users to a role with its permissions.
type RoleSummary struct {
	domain.Role
	Users int64
}

type RoleRepository interface {
	List(ctx context.Context) ([]RoleSummary, error)
	// Get returns the role with its permissions, or ErrRoleNotFound.
	Get(ctx context.Context, id uint) (*domain.Role, error)
	Members(ctx context.Context, roleID uint, limit int) ([]domain.User, int64, error)
	NameTaken(ctx context.Context, name string) (bool, error)
	Create(ctx context.Context, role *domain.Role, permissionIDs []uint) error
	// Update saves the display name and description and replaces permissions.
	Update(ctx context.Context, role *domain.Role, permissionIDs []uint) error
	Delete(ctx context.Context, id uint) error
	FindByIDs(ctx context.Context, ids []uint) ([]domain.Role, error)
	Count(ctx context.Context) (int64, error)
}

// PermissionSummary adds granting roles and direct-grant counts to a permission.
type PermissionSummary struct {
	domain.Permission
	Roles       []domain.Role
	DirectUsers int64
}

// PermissionRepository reads the code-declared permission catalogue. Modules
// own their definitions; administration assigns them but never invents them.
type PermissionRepository interface {
	List(ctx context.Context) ([]PermissionSummary, error)
	All(ctx context.Context) ([]domain.Permission, error)
	FindByIDs(ctx context.Context, ids []uint) ([]domain.Permission, error)
	Count(ctx context.Context) (int64, error)
}

const PasswordHasherBinding = "access.password_hasher"

// PasswordHasher keeps password implementation details outside application logic.
// Check must perform password work even when the stored hash is empty.
// NeedsRehash reports a hash made under a different algorithm or cost than
// the current configuration (Goravel Hash.NeedsRehash).
type PasswordHasher interface {
	Make(password string) (string, error)
	Check(password, hashed string) bool
	NeedsRehash(hashed string) bool
}

const SessionBinding = "access.session"

// Session manages authentication identity through the request lifecycle context.
// Implementations must not retain a request context between calls.
type Session interface {
	Login(ctx context.Context, userID uint) error
	Logout(ctx context.Context) error
	// UserID returns ErrUserNotFound when no authenticated identity is present.
	UserID(ctx context.Context) (uint, error)
}

const UserRepositoryBinding = "access.user_repository"

var ErrUserNotFound = errors.New("user not found")

type UserRepository interface {
	EmailExists(ctx context.Context, email string) (bool, error)
	FindByEmail(ctx context.Context, email string) (*domain.User, error)
	FindByID(ctx context.Context, id uint) (*domain.User, error)
	Create(ctx context.Context, user *domain.User) error
}

// Account token purposes.
const (
	TokenReset  = "reset"
	TokenVerify = "verify"
	TokenInvite = "invite"
	// TokenNotice records an "address already registered" email; it only
	// counts towards the issue limit and is never redeemed.
	TokenNotice = "notice"
)

// ErrTokenInvalid hides whether a link was unknown, used or expired.
var ErrTokenInvalid = errors.New("the link is invalid or has expired")

// AccountToken is a single-use authorization (an email link or an initial SSO
// enrollment proof held only in the server session). Only the SHA-256 hash of
// the secret is stored.
type AccountToken struct {
	ID        string
	UserID    uint
	Purpose   string
	Email     string
	Hash      string
	ExpiresAt time.Time
	CreatedAt time.Time
	// Mailed: the issuing call handed the link to a delivering mailer
	// (ADR-23 R64.3 §4). Recorded at issue, never changed.
	Mailed bool
}

// AccountTokens stores single-use tokens in the context's realm.
type AccountTokens interface {
	// Issue stores a token and withdraws earlier unused tokens for the same
	// person and purpose, unless limit (when positive) tokens were already
	// issued to them for that purpose since the given time: it then stores
	// nothing and reports false. The count and the insert are one step,
	// serialized per person, so concurrent requests cannot exceed the limit.
	Issue(ctx context.Context, token AccountToken, since time.Time, limit int) (bool, error)
	// Find returns an unused, unexpired token or ErrTokenInvalid.
	Find(ctx context.Context, purpose, hash string, now time.Time) (AccountToken, error)
	// Use marks a token used; false when it was used or expired meanwhile.
	Use(ctx context.Context, id string, now time.Time) (bool, error)
	// MarkEmailVerified records verification when the address is unchanged.
	MarkEmailVerified(ctx context.Context, userID uint, email string, at time.Time) (bool, error)
	// Redeem uses a reset or invitation token and applies it in one
	// transaction (PERF-F13, PA-22): the token is marked used, the account
	// gets the new password (its signed-in sessions end), its address is
	// marked verified and, for an invitation, the account becomes active.
	// False, with nothing written, when the token was used or expired
	// meanwhile, or the account no longer has the token's address or the
	// expected status (invited for an invitation, active for a reset).
	Redeem(ctx context.Context, redemption Redemption) (bool, error)
	// Revoke withdraws every unused token of the person for purpose and
	// reports how many it withdrew (ADR-23 R62.2).
	Revoke(ctx context.Context, userID uint, purpose string, now time.Time) (int, error)
	// Pending lists the unused, unexpired tokens of purpose, oldest first,
	// at most limit (ADR-23 R62.2). Only hashes are stored, so none carries
	// its secret.
	Pending(ctx context.Context, purpose string, now time.Time, limit int) ([]AccountToken, error)
}

// Redemption is one use of a reset or invitation token.
type Redemption struct {
	TokenID      string
	UserID       uint
	Email        string // the token's address
	PasswordHash string
	Activate     bool // an invitation: invited → active
	Now          time.Time
}

// AccountMail sends account emails (links) to one address.
type AccountMail interface {
	Send(ctx context.Context, to, subject, text string) error
}

// Session end reasons.
const (
	EndedSignedOut       = "signed_out"
	EndedRevoked         = "revoked"
	EndedPasswordChanged = "password_changed"
	EndedDeactivated     = "deactivated"
	EndedRehashed        = "rehashed"
	// EndedExpired marks an entry idle longer than the session lifetime:
	// its browser session has already expired.
	EndedExpired = "expired"
)

// AccountSession is one signed-in browser in the session index. Device is a
// short browser and system summary, never the full user agent.
type AccountSession struct {
	ID          string
	UserID      uint
	Device      string
	Address     string
	CreatedAt   time.Time
	LastSeenAt  time.Time
	EndedAt     *time.Time
	EndedReason string
}

// AccountSessions is the per-person session index. A signed-in session is
// valid only while its index entry is open, so ending an entry signs that
// browser out on its next request.
type AccountSessions interface {
	Start(ctx context.Context, session AccountSession) error
	// Touch reports whether the entry is open for the person, recording
	// activity at most once a minute.
	Touch(ctx context.Context, id string, userID uint, now time.Time) (bool, error)
	End(ctx context.Context, userID uint, id, reason string, now time.Time) (bool, error)
	// EndAll ends every open entry of a person except keep (may be empty).
	EndAll(ctx context.Context, userID uint, keep, reason string, now time.Time) (int, error)
	// Sessions lists a person's entries, newest first: open ones, or all.
	Sessions(ctx context.Context, userID uint, openOnly bool, limit int) ([]AccountSession, error)
	// EndIdle ends the person's open entries last seen before idleBefore
	// (EndedExpired).
	EndIdle(ctx context.Context, userID uint, idleBefore, now time.Time) (int, error)
}

// SessionHousekeeping maintains the session index of the realm in ctx
// (the landlord's, or the tenant's when ctx carries a tenant in scope.Scope). Each
// call touches at most limit entries, so callers repeat it in batches.
type SessionHousekeeping interface {
	// ExpireIdle ends open entries last seen before idleBefore (EndedExpired).
	ExpireIdle(ctx context.Context, idleBefore, now time.Time, limit int) (int, error)
	// PurgeEnded deletes entries that ended before endedBefore.
	PurgeEnded(ctx context.Context, endedBefore time.Time, limit int) (int, error)
}

// TokenRecovery marks a two-step verification recovery code; it does not
// expire and is used once.
const TokenRecovery = "recovery"

// TwoFactorState is an account's two-step verification. Secret is
// encrypted; empty when it is off.
type TwoFactorState struct {
	Secret    string
	EnabledAt *time.Time
	LastStep  int64
}

// ErrTwoFactorEnabled means an initial enrollment lost to an already confirmed
// factor. Persistence must return it without changing the factor or its codes.
var ErrTwoFactorEnabled = errors.New("two-step verification is already on")

// TwoFactors stores two-step verification in the context's realm.
type TwoFactors interface {
	TwoFactor(ctx context.Context, userID uint) (TwoFactorState, error)
	// EnableTwoFactor stores the encrypted secret, the step of the code that
	// confirmed it, and recovery codes (hashes), atomically only while MFA is off.
	// An enabled factor returns ErrTwoFactorEnabled without changing any state.
	EnableTwoFactor(ctx context.Context, userID uint, secret string, step int64, codes []string, at time.Time) error
	// UseTwoFactorStep records an accepted step; false when it is not later
	// than the last one (a replayed code).
	UseTwoFactorStep(ctx context.Context, userID uint, step int64) (bool, error)
	DisableTwoFactor(ctx context.Context, userID uint) error
	ReplaceRecoveryCodes(ctx context.Context, userID uint, codes []string, at time.Time) error
	UseRecoveryCode(ctx context.Context, userID uint, hash string, at time.Time) (bool, error)
	RecoveryCodesLeft(ctx context.Context, userID uint) (int, error)
}

// Secrets encrypts values that must be read back (authenticator secrets).
type Secrets interface {
	Encrypt(value string) (string, error)
	Decrypt(value string) (string, error)
}
