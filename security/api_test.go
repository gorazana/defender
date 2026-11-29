package security_test

import (
	"context"
	"errors"
	authcontract "github.com/goravel/framework/contracts/auth"
	configcontract "github.com/goravel/framework/contracts/config"
	foundationcontract "github.com/goravel/framework/contracts/foundation"
	httpcontract "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/foundation"
	"net/http"
	"net/http/httptest"
	corecontracts "github.com/gorazana/core/contracts"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/security"
	"strconv"
	"testing"
)

type apiTestConfig struct{ configcontract.Config }

func (apiTestConfig) GetString(string, ...string) string { return "test_session" }

type apiTestApp struct {
	foundationcontract.Application
	credentials corecontracts.APICredentials
	auth        authcontract.Auth
}

func (a apiTestApp) Make(any) (any, error)                              { return a.credentials, nil }
func (apiTestApp) MakeConfig() configcontract.Config                    { return apiTestConfig{} }
func (a apiTestApp) MakeAuth(...httpcontract.Context) authcontract.Auth { return a.auth }

type apiCookieAuth struct {
	authcontract.Auth
	raw string
}

func (a apiCookieAuth) Guard(string) authcontract.GuardDriver { return a }
func (a apiCookieAuth) ID() (string, error)                   { return a.raw, nil }

type apiTestRequest struct {
	httpcontract.ContextRequest
	origin     *http.Request
	next       bool
	status     int
	hasSession bool
}

func (r *apiTestRequest) Origin() *http.Request { return r.origin }
func (r *apiTestRequest) HasSession() bool      { return r.hasSession }
func (r *apiTestRequest) Next()                 { r.next = true }
func (r *apiTestRequest) Abort(status ...int)   { r.status = status[0] }
func (r *apiTestRequest) OriginPath() string    { return r.origin.URL.Path }

type embeddedHTTPContext interface{ httpcontract.Context }
type bearerContext struct {
	embeddedHTTPContext
	base    context.Context
	request *apiTestRequest
}

func (c *bearerContext) Value(k any) any                      { return c.base.Value(k) }
func (c *bearerContext) WithValue(k, v any)                   { c.base = context.WithValue(c.base, k, v) }
func (c *bearerContext) Request() httpcontract.ContextRequest { return c.request }

type apiTestMiddleware struct{}

func (apiTestMiddleware) Signature() string           { return "csrf" }
func (apiTestMiddleware) Handle(httpcontract.Context) { panic("unexpected cookie fallback") }

type apiTestCredentials struct {
	actor    corecontracts.APIActor
	revoked  bool
	allowed  bool
	ownerCtx context.Context
}

func (c *apiTestCredentials) Authenticate(context.Context, string, string) (corecontracts.APIActor, error) {
	return c.actor, nil
}
func (c *apiTestCredentials) Current(context.Context, string) (corecontracts.APIActor, error) {
	if c.revoked {
		return corecontracts.APIActor{}, errors.New("revoked")
	}
	return c.actor, nil
}
func (c *apiTestCredentials) Allows(ctx context.Context, _ string, id uint, _ string) (bool, error) {
	c.ownerCtx = corehttp.SessionAuthorizationContext(ctx)
	return c.allowed && id == c.actor.ID, nil
}
func bearerFixture(t *testing.T) (*bearerContext, *apiTestCredentials) {
	t.Helper()
	credentials := &apiTestCredentials{actor: corecontracts.APIActor{ID: corecontracts.APIIdentityBase + 1, OwnerID: 7, Name: "Integration", Prefix: "public"}}
	old := foundation.App
	foundation.App = apiTestApp{credentials: credentials}
	t.Cleanup(func() { foundation.App = old })
	// Bearer admission requires a declared operation (core/http BearerCSRF).
	module.Reset("access")
	module.APIOperations("access", module.APIOperation{Method: "GET", Path: "/api/fixture", OperationID: "access.fixture", Summary: "Fixture", Response: struct{}{}, AnyPrincipal: true})
	t.Cleanup(func() { module.Reset("core") })
	request := httptest.NewRequest("GET", "http://example.test/api/fixture", nil)
	request.Header.Set("Authorization", "Bearer public_secret")
	ctx := &bearerContext{base: context.Background(), request: &apiTestRequest{origin: request}}
	corehttp.BearerCSRF(apiTestMiddleware{}).Handle(ctx)
	if !ctx.request.next || ctx.request.status != 0 {
		t.Fatal("bearer fixture not authenticated")
	}
	return ctx, credentials
}

func TestBearerIdentityUsesCurrentIdentityAndNeverFallsBackAfterRevocation(t *testing.T) {
	ctx, credentials := bearerFixture(t)
	for _, adapter := range []contracts.Session{&security.Sessions{}, &security.MemberSessions{}} {
		id, err := adapter.UserID(ctx)
		if err != nil || id != credentials.actor.ID {
			t.Fatal(id, err)
		}
	}
	actor, err := (security.SupportActors{}).Find(ctx, credentials.actor.ID)
	if err != nil || actor == nil || actor.Name != "Integration" {
		t.Fatal(actor, err)
	}
	if actor, err := (security.SupportActors{}).Find(ctx, 7); err != nil || actor != nil {
		t.Fatal("bearer context resolved another actor", actor, err)
	}
	// PERF-F5: Names answers like Find, never reaching Inner for a bearer.
	names, err := (security.SupportActors{}).Names(ctx, []uint{credentials.actor.ID, 7, 0})
	if err != nil || len(names) != 1 || names[credentials.actor.ID] != (corecontracts.WorkspaceActorName{ID: credentials.actor.ID, Name: "Integration"}) {
		t.Fatal("bearer names", names, err)
	}
	credentials.revoked = true
	if names, err := (security.SupportActors{}).Names(ctx, []uint{credentials.actor.ID}); err == nil || len(names) != 0 {
		t.Fatal("revoked bearer named", names, err)
	}
	for _, adapter := range []contracts.Session{&security.Sessions{}, &security.MemberSessions{}} {
		if id, err := adapter.UserID(ctx); err == nil || id != 0 {
			t.Fatal("revocation fell back", id, err)
		}
	}
}

func TestBearerPermissionsRemainAttenuatedBeforeHumanOrSupportFallback(t *testing.T) {
	ctx, c := bearerFixture(t)
	checker := security.SupportChecker{}
	if allowed, err := checker.Allows(ctx, c.actor.ID, "files.files.view"); err != nil || allowed {
		t.Fatal(allowed, err)
	}
	c.allowed = true
	if allowed, err := checker.Allows(ctx, c.actor.ID, "files.files.view"); err != nil || !allowed {
		t.Fatal(allowed, err)
	}
	if allowed, err := checker.Allows(ctx, 7, "files.files.view"); err != nil || allowed {
		t.Fatal(allowed, err)
	}
	if _, handled, _ := corehttp.BearerIdentity(c.ownerCtx); handled {
		t.Fatal("owner lookup still bears token")
	}
}

func TestSyntheticAPIIdentityCannotStartBrowserSession(t *testing.T) {
	for _, adapter := range []contracts.Session{&security.Sessions{}, &security.MemberSessions{}} {
		if err := adapter.Login(context.Background(), corecontracts.APIIdentityBase+1); !errors.Is(err, contracts.ErrUserNotFound) {
			t.Fatal(err)
		}
	}
}

func TestCookieWithLegacySupportIdentityCannotAuthenticateAsService(t *testing.T) {
	old := foundation.App
	t.Cleanup(func() { foundation.App = old })
	raw := strconv.FormatUint(uint64(corecontracts.ServiceIdentityBase), 10)
	foundation.App = apiTestApp{auth: apiCookieAuth{raw: raw}}
	for _, tenant := range []bool{false, true} {
		base := context.Background()
		if tenant {
			base = corecontracts.WithTenantScope(base, corecontracts.TenantScope{TenantID: 1, Connection: "fixture"})
		}
		ctx := &bearerContext{base: base, request: &apiTestRequest{hasSession: true}}
		if id, err := (&security.Sessions{}).UserID(ctx); id != 0 || !errors.Is(err, contracts.ErrUserNotFound) {
			t.Fatal("legacy cookie accepted", tenant, id, err)
		}
	}
}

func TestLandlordLoginRejectsBothSyntheticKindsButKeepsHighHumans(t *testing.T) {
	for _, id := range []uint{(1 << 62) + 1, (1 << 62) + (1 << 61)} {
		if err := (&security.Sessions{}).Login(context.Background(), id); !errors.Is(err, contracts.ErrUserNotFound) {
			t.Fatal(id, err)
		}
	}
	for _, id := range []uint{(1 << 61) + 1, 1 << 62} {
		if err := (&security.Sessions{}).Login(context.Background(), id); errors.Is(err, contracts.ErrUserNotFound) {
			t.Fatal("valid human rejected as synthetic", id)
		}
	}
}

type apiDirectory struct {
	contracts.UserDirectory
	user *domain.User
	err  error
}

func (d apiDirectory) Get(context.Context, uint) (*domain.User, error) { return d.user, d.err }
func TestAPICatalogueListsCurrentExplicitHumanGrants(t *testing.T) {
	user := &domain.User{Name: "Owner", Status: domain.StatusActive, Permissions: []domain.Permission{{Name: "files.files.view", Module: "files", Description: "Read files"}, {Name: "support.sessions.use", Module: "support"}}}
	user.ID = 7
	directory := apiDirectory{user: user}
	adapter := security.APIGrantCatalogue{Directory: func(context.Context) (contracts.UserDirectory, error) { return directory, nil }}
	grants, err := adapter.Available(context.Background(), 7)
	if err != nil || len(grants) != 1 || grants[0].Name != "files.files.view" {
		t.Fatal(grants, err)
	}
	user.Status = domain.StatusInactive
	if grants, err := adapter.Available(context.Background(), 7); err != nil || len(grants) != 0 {
		t.Fatal(grants, err)
	}
	user.Status = domain.StatusActive
	if grants, err := adapter.Available(context.Background(), corecontracts.APIIdentityBase+1); err != nil || len(grants) != 0 {
		t.Fatal(grants, err)
	}
	for _, id := range []uint{(1 << 61) + 1, 1 << 62} {
		user.ID = id
		if grants, err := adapter.Available(context.Background(), id); err != nil || len(grants) != 1 {
			t.Fatal("high human grants rejected", id, grants, err)
		}
	}
}
