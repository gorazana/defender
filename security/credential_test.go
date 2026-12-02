package security

import (
	"context"
	"errors"
	"fmt"
	"testing"

	contractshttp "github.com/goravel/framework/contracts/http"
	contractssession "github.com/goravel/framework/contracts/session"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
)

// Package-internal fakes: the minimum of a Goravel request that session
// validation touches.
type httpContext = contractshttp.Context

type fakeRequest struct {
	httpContext
	values map[any]any
	err    error
	req    *fakeContextRequest
	// parent answers the keys values does not hold (a tenant scope).
	parent context.Context
}

func (r *fakeRequest) Value(key any) any {
	if value, ok := r.values[key]; ok {
		return value
	}
	if r.parent != nil {
		return r.parent.Value(key)
	}
	return nil
}
func (r *fakeContextRequest) HasSession() bool                  { return true }
func (r *fakeRequest) WithValue(key, value any)                 { r.values[key] = value }
func (r *fakeRequest) Err() error                               { return r.err }
func (r *fakeRequest) Request() contractshttp.ContextRequest    { return r.req }
func (r *fakeContextRequest) Session() contractssession.Session { return r.session }

type fakeContextRequest struct {
	contractshttp.ContextRequest
	session *fakeSession
}

type fakeSession struct {
	contractssession.Session
	values map[string]any
}

func (s *fakeSession) Get(key string, defaults ...any) any {
	if value, ok := s.values[key]; ok {
		return value
	}
	if len(defaults) > 0 {
		return defaults[0]
	}
	return nil
}

func newFakeRequest() *fakeRequest {
	session := &fakeSession{values: map[string]any{credentialKey("user"): "stamp"}}
	return &fakeRequest{values: map[any]any{}, req: &fakeContextRequest{session: session}}
}

// stubCredentialMatch makes the stamp comparison succeed (it needs app.key).
func stubCredentialMatch(t *testing.T) {
	t.Helper()
	previous := matchCredential
	matchCredential = func(contractshttp.Context, string, uint, string) bool { return true }
	t.Cleanup(func() { matchCredential = previous })
}

func TestValidateSessionSignsOutOnlyForAccountState(t *testing.T) {
	stubCredentialMatch(t)
	outage := &pgconn.PgError{Code: "53300"}
	for _, tc := range []struct {
		name        string
		credErr     error
		active      bool
		open        bool
		deviceErr   error
		unavailable bool
		signedOut   bool
	}{
		{name: "valid", active: true, open: true},
		{name: "not found", credErr: contracts.ErrUserNotFound, signedOut: true},
		{name: "inactive", active: false, open: true, signedOut: true},
		{name: "closed device", active: true, open: false, signedOut: true},
		{name: "credential outage", credErr: fmt.Errorf("credential: %w", outage), unavailable: true},
		{name: "unknown credential error", credErr: errors.New("bad column"), unavailable: true},
		{name: "device touch outage", active: true, deviceErr: errors.New("driver: bad connection"), unavailable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := newFakeRequest()
			id, err := validateSession(request, "user", "7", 7,
				func() (bool, string, error) { return tc.active, "hash", tc.credErr },
				func() (bool, error) { return tc.open, tc.deviceErr })
			switch {
			case tc.signedOut:
				if !errors.Is(err, contracts.ErrUserNotFound) || errs.KindOf(err) == errs.Unavailable {
					t.Fatalf("err = %v, want signed out", err)
				}
			case tc.unavailable:
				if errs.KindOf(err) != errs.Unavailable || errors.Is(err, contracts.ErrUserNotFound) {
					t.Fatalf("err = %v, want unavailable and not signed out", err)
				}
				cause := tc.credErr
				if cause == nil {
					cause = tc.deviceErr
				}
				if !errors.Is(err, cause) {
					t.Fatalf("unavailable failure lost its store cause: %v", err)
				}
			default:
				if err != nil || id != 7 {
					t.Fatalf("valid session: %d %v", id, err)
				}
			}
		})
	}
}

func TestValidateSessionFailureIsMemoisedPerRequest(t *testing.T) {
	stubCredentialMatch(t)
	request := newFakeRequest()
	calls := 0
	credential := func() (bool, string, error) { calls++; return false, "", &pgconn.PgError{Code: "57P03"} }
	device := func() (bool, error) { return true, nil }
	validate := func(raw string) (uint, error) {
		if id, hit, err := cachedIdentity(request, "user", raw); hit {
			return id, err
		}
		return validateSession(request, "user", raw, 7, credential, device)
	}
	for i := 0; i < 10; i++ {
		if _, err := validate("7"); errs.KindOf(err) != errs.Unavailable {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if calls != 1 {
		t.Fatalf("%d failing lookups in one request, want 1", calls)
	}
	// Another session value (a sign-in later in the request) is not served
	// the memo; forgetting clears it.
	if _, err := validate("8"); err == nil || calls != 2 {
		t.Fatalf("different raw value: calls=%d", calls)
	}
	forgetValidated(request, "user")
	if _, hit, _ := cachedIdentity(request, "user", "8"); hit {
		t.Fatal("forgetValidated kept the failure")
	}
}

func TestValidateSessionCancellationIsNotCachedOrClassified(t *testing.T) {
	stubCredentialMatch(t)
	request := newFakeRequest()
	request.err = context.Canceled
	_, err := validateSession(request, "user", "7", 7,
		func() (bool, string, error) { return false, "", fmt.Errorf("query: %w", context.Canceled) },
		func() (bool, error) { return true, nil })
	if !errors.Is(err, context.Canceled) || errs.KindOf(err) == errs.Unavailable || errors.Is(err, contracts.ErrUserNotFound) {
		t.Fatalf("err = %v, want the cancellation", err)
	}
	if _, hit, _ := cachedIdentity(request, "user", "7"); hit {
		t.Fatal("cancellation memoised")
	}
}

// stubGuard makes every guard's session value raw.
func stubGuard(t *testing.T, raw string) {
	t.Helper()
	previous := guardID
	guardID = func(contractshttp.Context, string) (string, error) { return raw, nil }
	t.Cleanup(func() { guardID = previous })
}

// The production adapters memoise a store failure: ten identity checks in
// one request make one failing lookup, and none of them signs out.
func TestSessionsUserIDMemoisesAStoreFailure(t *testing.T) {
	stubCredentialMatch(t)
	stubGuard(t, "7")
	calls := 0
	previous := landlordCredential
	landlordCredential = func(contractshttp.Context, uint) (bool, string, error) {
		calls++
		return false, "", fmt.Errorf("credential: %w", &pgconn.PgError{Code: "53300"})
	}
	t.Cleanup(func() { landlordCredential = previous })
	request := newFakeRequest()
	for i := 0; i < 10; i++ {
		if _, err := (&Sessions{}).UserID(request); errs.KindOf(err) != errs.Unavailable || errors.Is(err, contracts.ErrUserNotFound) {
			t.Fatalf("check %d: %v, want unavailable and not signed out", i, err)
		}
	}
	if calls != 1 {
		t.Fatalf("%d failing lookups in one request, want 1", calls)
	}
}

func TestMemberSessionsUserIDMemoisesAStoreFailure(t *testing.T) {
	stubCredentialMatch(t)
	stubGuard(t, "7")
	opens := 0
	previous := memberCredential
	memberCredential = func(context.Context) (func(uint) (bool, string, error), error) {
		opens++
		return nil, errors.New("tenant connection: driver: bad connection")
	}
	t.Cleanup(func() { memberCredential = previous })
	request := newFakeRequest()
	request.parent = scope.WithTenant(context.Background(), 3)
	for i := 0; i < 10; i++ {
		if _, err := (&MemberSessions{}).UserID(request); errs.KindOf(err) != errs.Unavailable || errors.Is(err, contracts.ErrUserNotFound) {
			t.Fatalf("check %d: %v, want unavailable and not signed out", i, err)
		}
	}
	if opens != 1 {
		t.Fatalf("%d failing store opens in one request, want 1", opens)
	}
}
