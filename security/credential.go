package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"

	contractshttp "github.com/goravel/framework/contracts/http"
	"github.com/gorazana/core/authz/permissionset"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/contracts"
)

// A session is valid only while the account it names is active and its
// password is unchanged since sign-in. Sign-in stores a keyed stamp of the
// current password hash; every read recomputes it. Changing or resetting a
// password therefore revokes every other session, and deactivation revokes all
// of them, without a schema change. The stamp is an HMAC under the
// application key, so the session store never holds the hash itself.

var errMissingAppKey = errors.New("app.key is required to sign session credentials")

// credentialKey sits next to the guard's own auth_<guard>_id session key.
func credentialKey(guard string) string { return "auth_" + guard + "_credential" }

func credentialStamp(guard string, userID uint, passwordHash string) (string, error) {
	key := facades.Config().GetString("app.key")
	if key == "" {
		return "", errMissingAppKey
	}
	mac := hmac.New(sha256.New, []byte(key))
	for _, part := range []string{"session-credential", guard, strconv.FormatUint(uint64(userID), 10), passwordHash} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// rememberCredential stores the stamp after the guard has regenerated the
// session, so the new session ID carries it and the old one never did.
func rememberCredential(request contractshttp.Context, guard string, userID uint, passwordHash string) error {
	stamp, err := credentialStamp(guard, userID, passwordHash)
	if err != nil {
		return err
	}
	request.Request().Session().Put(credentialKey(guard), stamp)
	forgetValidated(request, guard)
	return nil
}

// credentialMatches compares the stored stamp in constant time.
func credentialMatches(request contractshttp.Context, guard string, userID uint, passwordHash string) bool {
	stored, _ := request.Request().Session().Get(credentialKey(guard)).(string)
	if stored == "" {
		return false
	}
	want, err := credentialStamp(guard, userID, passwordHash)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(stored), []byte(want))
}

// validatedIdentity memoises one check per request and guard: a success, or
// a store failure (PERF-F2), so an outage costs one failing lookup per
// request instead of one per identity check. It is keyed by the guard's raw
// session value (and, for a success, the stamp), so a sign-in or sign-out
// later in the same request is never served a stale answer. The permission
// cache identity and generation bind the result to the current store and
// account snapshot, including a different physical store for the same tenant.
type validatedIdentity struct {
	raw, stamp  string
	userID      uint
	err         error
	permissions *permissionset.Cache
	generation  uint64
}

type validatedKey struct{ guard string }

// cachedIdentity returns the memoised answer for guard and raw: hit is false
// when there is none.
func cachedIdentity(request contractshttp.Context, guard, raw string) (id uint, hit bool, err error) {
	cached, ok := request.Value(validatedKey{guard}).(validatedIdentity)
	if !ok || cached.raw != raw {
		return 0, false, nil
	}
	current := permissionset.From(request)
	if cached.permissions != current || (current != nil && cached.generation != current.Generation()) {
		return 0, false, nil
	}
	if cached.err != nil {
		return 0, true, cached.err
	}
	if cached.userID == 0 {
		return 0, false, nil
	}
	stored, _ := request.Request().Session().Get(credentialKey(guard)).(string)
	if stored == "" || stored != cached.stamp {
		return 0, false, nil
	}
	return cached.userID, true, nil
}

// cacheFailure memoises a store failure for the rest of the request.
func cacheFailure(request contractshttp.Context, guard, raw string, err error) {
	cacheValidation(request, guard, validatedIdentity{raw: raw, err: err})
}

// storeFailure turns a store error met while validating a session into the
// port's answer: the caller's own cancellation stays as it is (not cached:
// nothing more runs for an aborted request); anything else is classified as
// unavailable (never "signed out", PERF-F2) and memoised.
func storeFailure(request contractshttp.Context, guard, raw string, err error) error {
	if coredatabase.Aborted(request, err) {
		return err
	}
	err = coredatabase.Classify(err)
	cacheFailure(request, guard, raw, err)
	return err
}

// matchCredential is credentialMatches (a seam for tests).
var matchCredential = credentialMatches

// validateSession confirms the identity id read from guard's session value
// raw: the persisted account is active, its password unchanged since this
// session signed in, and the session's device entry still open. An inactive
// account, a changed password or a closed device signs out
// (ErrUserNotFound); a store failure does not (storeFailure).
func validateSession(request contractshttp.Context, guard, raw string, id uint, credential func() (bool, string, error), device func() (bool, error)) (uint, error) {
	active, hash, err := credential()
	if errors.Is(err, contracts.ErrUserNotFound) {
		return 0, contracts.ErrUserNotFound
	}
	if err != nil {
		return 0, storeFailure(request, guard, raw, err)
	}
	if !active || !matchCredential(request, guard, id, hash) {
		return 0, contracts.ErrUserNotFound
	}
	open, err := device()
	if err != nil {
		return 0, storeFailure(request, guard, raw, err)
	}
	if !open {
		return 0, contracts.ErrUserNotFound
	}
	cacheIdentity(request, guard, raw, id)
	return id, nil
}

func cacheIdentity(request contractshttp.Context, guard, raw string, userID uint) {
	stamp, _ := request.Request().Session().Get(credentialKey(guard)).(string)
	cacheValidation(request, guard, validatedIdentity{raw: raw, stamp: stamp, userID: userID})
}

func cacheValidation(request contractshttp.Context, guard string, cached validatedIdentity) {
	cached.permissions = permissionset.From(request)
	if cached.permissions != nil {
		cached.generation = cached.permissions.Generation()
	}
	request.WithValue(validatedKey{guard}, cached)
}

// forgetValidated also drops the request's permission sets (PERF-F4): a
// credential or stamp change in this request (sign-in, sign-out, password
// change) starts fresh sets. rememberCredential goes through here.
func forgetValidated(request contractshttp.Context, guard string) {
	request.WithValue(validatedKey{guard}, validatedIdentity{})
	permissionset.Forget(request)
}

func parseGuardID(raw string) (uint, error) {
	id, err := strconv.ParseUint(raw, 10, strconv.IntSize)
	if err != nil || id == 0 {
		return 0, contracts.ErrUserNotFound
	}
	return uint(id), nil
}

// hmacEqual compares two stamps in constant time.
func hmacEqual(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }
