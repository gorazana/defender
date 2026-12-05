package security

import (
	"context"
	"crypto/hmac"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/goravel/framework/auth/access"
	contractsaccess "github.com/goravel/framework/contracts/auth/access"
	contractshttp "github.com/goravel/framework/contracts/http"
	frameworksession "github.com/goravel/framework/session"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/settings"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
)

// TwoFactorRequiredSetting makes two-step verification mandatory for the
// realm (the platform value is the default for tenants).
const TwoFactorRequiredSetting = "access.security.mfa_required"

// TwoFactorRolesSetting requires it for holders of the listed role names
// (comma-separated) when it is not required for everyone.
const TwoFactorRolesSetting = "access.security.mfa_roles"

// Secrets encrypts with the application key (Goravel Crypt).
type Secrets struct{}

var _ contracts.Secrets = Secrets{}

func (Secrets) Encrypt(value string) (string, error) { return facades.Crypt().EncryptString(value) }
func (Secrets) Decrypt(value string) (string, error) { return facades.Crypt().DecryptString(value) }

// A sign-in held for its second step: the person, where (realm), when, and
// the failed attempts. It lives only in the server-side session.
const (
	pendingExternal = "auth_pending_external"
	pendingUser     = "auth_pending_user"
	pendingRealm    = "auth_pending_realm"
	pendingAt       = "auth_pending_at"
	pendingAttempts = "auth_pending_attempts"
	// pendingCredential binds the held sign-in to the account's password
	// (a keyed stamp, as for signed-in sessions): a password change or
	// reset, or deactivation, while it is held ends it.
	pendingCredential = "auth_pending_credential"
	// PendingLifetime and PendingAttempts bound a held sign-in.
	PendingLifetime = 5 * time.Minute
	PendingAttempts = 5
)

func realmKey(ctx context.Context) string {
	if tenant := scope.From(ctx).Tenant; tenant != 0 {
		return fmt.Sprintf("tenant:%d", tenant)
	}
	return "platform"
}

// pendingStamp is the held sign-in's credential stamp for the realm.
func pendingStamp(ctx context.Context, userID uint) (string, error) {
	active, hash, err := currentCredential(ctx, userID)
	if err != nil {
		return "", err
	}
	if !active {
		return "", contracts.ErrUserNotFound
	}
	return credentialStamp("pending:"+realmKey(ctx), userID, hash)
}

// currentCredential reads the account's status and password hash in the
// realm of ctx (the tenant's own store for a tenant host).
func currentCredential(ctx context.Context, userID uint) (bool, string, error) {
	if scope.From(ctx).Tenant != 0 {
		users, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			return false, "", err
		}
		return users.Credential(ctx, userID)
	}
	return repositories.NewUsers().Credential(ctx, userID)
}

// HoldSignIn remembers a person who passed the password step.
func HoldSignIn(ctx context.Context, userID uint) error {
	request, err := sessionRequest(ctx)
	if err != nil {
		return err
	}
	stamp, err := pendingStamp(ctx, userID)
	if err != nil {
		return err
	}
	session := request.Request().Session()
	// A new session ID: the held sign-in never reuses the anonymous one.
	if err := session.Regenerate(); err != nil {
		return err
	}
	frameworksession.WriteCookie(request, session)
	session.Forget(pendingExternal)
	session.Put(pendingUser, strconv.FormatUint(uint64(userID), 10))
	session.Put(pendingRealm, realmKey(ctx))
	session.Put(pendingAt, strconv.FormatInt(time.Now().Unix(), 10))
	session.Put(pendingAttempts, "0")
	session.Put(pendingCredential, stamp)
	return nil
}

// HeldSignIn returns the held person, or 0 when none is held here, it
// expired, or the account's password or status changed since it was held
// (the held sign-in is then dropped).
func HeldSignIn(ctx context.Context) uint {
	request, err := sessionRequest(ctx)
	if err != nil {
		return 0
	}
	session := request.Request().Session()
	id, _ := strconv.ParseUint(fmt.Sprint(session.Get(pendingUser)), 10, strconv.IntSize)
	at, _ := strconv.ParseInt(fmt.Sprint(session.Get(pendingAt)), 10, 64)
	if id == 0 || fmt.Sprint(session.Get(pendingRealm)) != realmKey(ctx) || time.Since(time.Unix(at, 0)) > PendingLifetime {
		return 0
	}
	stored, _ := session.Get(pendingCredential).(string)
	want, err := pendingStamp(ctx, uint(id))
	if stored == "" || err != nil || !hmac.Equal([]byte(stored), []byte(want)) {
		ClearHeldSignIn(ctx)
		return 0
	}
	return uint(id)
}

// FailHeldSignIn counts a wrong code; it reports false once the attempts
// are used up, and the held sign-in is then dropped.
func FailHeldSignIn(ctx context.Context) bool {
	request, err := sessionRequest(ctx)
	if err != nil {
		return false
	}
	session := request.Request().Session()
	attempts, _ := strconv.Atoi(fmt.Sprint(session.Get(pendingAttempts)))
	attempts++
	if attempts >= PendingAttempts {
		ClearHeldSignIn(ctx)
		return false
	}
	session.Put(pendingAttempts, strconv.Itoa(attempts))
	return true
}

// ClearHeldSignIn drops the held sign-in.
func ClearHeldSignIn(ctx context.Context) {
	if request, err := sessionRequest(ctx); err == nil {
		request.Request().Session().Forget(pendingUser, pendingRealm, pendingAt, pendingAttempts, pendingExternal, pendingCredential)
	}
}

type enrolmentKey struct{}

// EnrolmentRequired reports whether the signed-in person must turn on
// two-step verification before using anything else (memoised per request).
func EnrolmentRequired(ctx context.Context) bool {
	request, ok := ctx.(contractshttp.Context)
	if ok {
		if cached, found := request.Value(enrolmentKey{}).(bool); found {
			return cached
		}
	}
	required := false
	// Synthetic identities have no enrolment of their own; their human
	// operator or owner follows the account's authentication policy.
	if id, err := (&Sessions{}).UserID(ctx); err == nil && corecontracts.IdentityKindOf(id) == corecontracts.IdentityHuman && PolicyApplies(ctx, id) {
		state, err := Store().TwoFactor(ctx, id)
		required = err != nil || state.EnabledAt == nil
	}
	if ok {
		request.WithValue(enrolmentKey{}, required)
	}
	return required
}

// RequireEnrolment denies every Gate ability while the realm requires
// two-step verification and the signed-in person has not turned it on; the
// account page (which needs no ability) is where they turn it on.
func RequireEnrolment(gate contractsaccess.Gate) {
	gate.Before(func(ctx context.Context, _ string, _ map[string]any) contractsaccess.Response {
		if EnrolmentRequired(ctx) {
			return access.NewDenyResponse("Two-step verification is required.")
		}
		return nil
	})
}

// PolicyApplies reports whether the realm's policy requires two-step
// verification for the person: for everyone, or for a listed role they hold.
func PolicyApplies(ctx context.Context, userID uint) bool {
	if settings.Bool(ctx, TwoFactorRequiredSetting, false) {
		return true
	}
	roles := map[string]bool{}
	storedRoles := strings.TrimSpace(settings.String(ctx, TwoFactorRolesSetting, ""))
	for _, name := range strings.Split(storedRoles, ",") {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			roles[name] = true
		}
	}
	return len(roles) > 0 && holdsRole(ctx, userID, roles)
}

// holdsRole reports whether the person holds one of the named roles.
func holdsRole(ctx context.Context, userID uint, roles map[string]bool) bool {
	var users contracts.UserRepository = repositories.NewUsers()
	if scope.From(ctx).Tenant != 0 {
		member, _, _, _, err := repositories.NewMemberRepositories(ctx)
		if err != nil {
			return true // fail closed
		}
		users = member
	}
	user, err := users.FindByID(ctx, userID)
	if err != nil {
		return true
	}
	for _, role := range user.Roles {
		if roles[strings.ToLower(role.Name)] {
			return true
		}
	}
	return false
}

// HoldExternalSignIn uses the same MFA lifetime, attempt limits and rotation.
func HoldExternalSignIn(ctx context.Context, id uint) error {
	if err := HoldSignIn(ctx, id); err != nil {
		return err
	}
	r, err := sessionRequest(ctx)
	if err != nil {
		return err
	}
	r.Request().Session().Put(pendingExternal, "1")
	return nil
}
func HeldExternalSignIn(ctx context.Context) bool {
	r, e := sessionRequest(ctx)
	return e == nil && HeldSignIn(ctx) != 0 && r.Request().Session().Get(pendingExternal) == "1"
}
