package middleware

import (
	"errors"
	"testing"

	contractshttp "github.com/goravel/framework/contracts/http"
	mockshttp "github.com/goravel/framework/mocks/http"
	"github.com/stretchr/testify/mock"
)

type throttleCase struct {
	ctx      *mockshttp.Context
	request  *mockshttp.ContextRequest
	response *mockshttp.ContextResponse
	store    *mockshttp.Store
	limit    *mockshttp.Limit
	handler  *throttle
	refused  error
	probe    error
}

func newThrottleCase(t *testing.T) *throttleCase {
	c := &throttleCase{
		ctx:      mockshttp.NewContext(t),
		request:  mockshttp.NewContextRequest(t),
		response: mockshttp.NewContextResponse(t),
		store:    mockshttp.NewStore(t),
		limit:    mockshttp.NewLimit(t),
	}
	c.ctx.EXPECT().Request().Return(c.request).Maybe()
	c.ctx.EXPECT().Response().Return(c.response).Maybe()
	c.response.EXPECT().Header(mock.Anything, mock.Anything).Return(c.response).Maybe()
	c.limit.EXPECT().GetStore().Return(c.store).Maybe()
	c.limit.EXPECT().GetKey().Return("auth:login:ip:203.0.113.9").Maybe()
	limiter := mockshttp.NewRateLimiter(t)
	limiter.EXPECT().Limiter("access.login").Return(func(contractshttp.Context) []contractshttp.Limit {
		return []contractshttp.Limit{c.limit}
	})
	c.handler = &throttle{
		name:        "access.login",
		limiter:     func() contractshttp.RateLimiter { return limiter },
		probe:       func(contractshttp.Context) error { return c.probe },
		unavailable: func(_ contractshttp.Context, err error) { c.refused = err },
	}
	return c
}

func TestThrottleFailsClosedWhenTheStoreFails(t *testing.T) {
	c := newThrottleCase(t)
	outage := errors.New("dial tcp 10.0.0.5:6379: connection refused")
	c.store.EXPECT().Take(c.ctx, "throttle:access.login:0:auth:login:ip:203.0.113.9").Return(0, 0, 0, false, outage)
	c.handler.Handle(c.ctx)
	if !errors.Is(c.refused, outage) {
		t.Fatalf("a store error must refuse the request, got %v", c.refused)
	}
	c.request.AssertNotCalled(t, "Next")
}

func TestThrottlePassesWithinTheLimit(t *testing.T) {
	c := newThrottleCase(t)
	c.store.EXPECT().Take(c.ctx, "throttle:access.login:0:auth:login:ip:203.0.113.9").Return(20, 19, 0, true, nil)
	c.request.EXPECT().Next().Once()
	c.handler.Handle(c.ctx)
	if c.refused != nil {
		t.Fatalf("unexpected refusal: %v", c.refused)
	}
}

func TestThrottleRefusesOverTheLimitWithTheLimitResponse(t *testing.T) {
	c := newThrottleCase(t)
	c.store.EXPECT().Take(c.ctx, "throttle:access.login:0:auth:login:ip:203.0.113.9").Return(20, 0, 0, false, nil)
	denied := false
	c.limit.EXPECT().GetResponse().Return(func(contractshttp.Context) { denied = true })
	c.handler.Handle(c.ctx)
	if !denied || c.refused != nil {
		t.Fatalf("over-limit requests use the limit's response (denied=%v, refused=%v)", denied, c.refused)
	}
	c.request.AssertNotCalled(t, "Next")
}

func TestThrottleFailsClosedWhenTheStoreIsUnreachable(t *testing.T) {
	c := newThrottleCase(t)
	c.probe = errors.New("redis: connection pool timeout")
	c.handler.Handle(c.ctx)
	if !errors.Is(c.refused, c.probe) {
		t.Fatalf("an unreachable store must refuse before taking a token, got %v", c.refused)
	}
	c.store.AssertNotCalled(t, "Take", mock.Anything, mock.Anything)
	c.request.AssertNotCalled(t, "Next")
}
