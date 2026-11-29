package middleware

import (
	"fmt"
	"strconv"
	"time"

	contractshttp "github.com/goravel/framework/contracts/http"

	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
)

// Throttle is Goravel's Throttle middleware for the authentication routes,
// with one deliberate difference: it fails closed. Goravel v1.18.0 logs a
// rate-limit store error and lets the request through
// (framework http/middleware/throttle.go, docs digest D18), so a shared
// cache outage (CACHE_STORE=redis) would silently remove every sign-in,
// registration, password and recovery limit. These routes answer 503
// instead until the store recovers. Keys, headers and refusal responses
// match the framework middleware, so limits are counted identically.
//
// A short write probe runs before the limits: the framework store takes a
// cache lock with BlockWithTicker for the whole limit interval (up to an
// hour) before reporting an unreachable store, so without the probe an
// outage would hold each request until the HTTP timeout.
func Throttle(name string) contractshttp.Middleware {
	return &throttle{name: name, limiter: facades.RateLimiter, probe: probeStore, unavailable: storeUnavailable}
}

type throttle struct {
	name        string
	limiter     func() contractshttp.RateLimiter
	probe       func(ctx contractshttp.Context) error
	unavailable func(ctx contractshttp.Context, err error)
}

// probeStore writes a short-lived key to the default cache store, the
// store Goravel's limits use (http/limit.NewLimit).
func probeStore(ctx contractshttp.Context) error {
	return facades.Cache().WithContext(ctx).Put("access:throttle:probe", "1", 10*time.Second)
}

func (t *throttle) Signature() string { return "access:throttle:" + t.name }

func (t *throttle) Handle(ctx contractshttp.Context) {
	if define := t.limiter().Limiter(t.name); define != nil {
		limits := define(ctx)
		if len(limits) > 0 {
			if err := t.probe(ctx); err != nil {
				t.unavailable(ctx, err)
				return
			}
		}
		for index, limit := range limits {
			tokens, remaining, reset, ok, err := limit.GetStore().Take(ctx, throttleKey(ctx, limit, t.name, index))
			if err != nil {
				t.unavailable(ctx, err)
				return
			}
			resetAt := time.Unix(0, int64(reset)).UTC()
			ctx.Response().Header("X-RateLimit-Limit", strconv.FormatUint(tokens, 10))
			ctx.Response().Header("X-RateLimit-Remaining", strconv.FormatUint(remaining, 10))
			if !ok {
				retry := int(time.Until(resetAt).Seconds())
				if retry < 0 {
					retry = 0
				}
				ctx.Response().Header("X-RateLimit-Reset", strconv.FormatInt(resetAt.Unix(), 10))
				ctx.Response().Header("Retry-After", strconv.Itoa(retry))
				if respond := limit.GetResponse(); respond != nil {
					respond(ctx)
				} else {
					ctx.Request().Abort(contractshttp.StatusTooManyRequests)
				}
				return
			}
		}
	}
	ctx.Request().Next()
}

// throttleKey is the framework's key format, so switching middleware keeps
// existing buckets.
func throttleKey(ctx contractshttp.Context, limit contractshttp.Limit, name string, index int) string {
	if key := limit.GetKey(); key != "" {
		return fmt.Sprintf("throttle:%s:%d:%s", name, index, key)
	}
	return fmt.Sprintf("throttle:%s:%d:%s:%s", name, index, ctx.Request().Ip(), ctx.Request().Path())
}

func storeUnavailable(ctx contractshttp.Context, err error) {
	corehttp.Log(ctx).Errorf("Rate limit store unavailable; refusing %s %s: %v", ctx.Request().Method(), ctx.Request().Path(), err)
	ctx.Response().Header("Retry-After", "30")
	message := corehttp.Text(ctx, "access.rate_limit_unavailable", nil)
	if corehttp.BackWithNotice(ctx, corehttp.ToneWarning, message) {
		return
	}
	// A render failure still refuses: the status is what matters here.
	_ = corehttp.FailedResponse(ctx, contractshttp.StatusServiceUnavailable, message).Render()
	ctx.Request().Abort(contractshttp.StatusServiceUnavailable)
}
