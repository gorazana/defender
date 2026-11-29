package middleware

import (
	"crypto/sha256"
	"fmt"
	"net"
	corecontracts "github.com/gorazana/core/contracts"
	"strings"

	contractshttp "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/http/limit"
	corehttp "github.com/gorazana/core/http"
)

// PeerIP deliberately ignores forwarded headers. Configure a verified proxy
// boundary before trusting those headers for security-sensitive rate limits.
func peerIP(ctx contractshttp.Context) string {
	return PeerKey(ctx.Request().Origin().RemoteAddr)
}

// PeerKey groups an IPv6 peer by its /64 network, which one subscriber
// usually controls, so rotating addresses inside it shares one budget. IPv4
// and IPv4-mapped peers keep their full address.
func PeerKey(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	ip := net.ParseIP(address)
	if ip == nil {
		return address
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// AccountKey identifies one sign-in identity on one host without storing the
// address in the limiter's cache keys.
func AccountKey(host, email string) string {
	email = strings.ToLower(strings.TrimSpace(email))
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ToLower(host)+"\x00"+email)))
}
func RegisterRateLimiters(limiter contractshttp.RateLimiter) {
	denied := func(ctx contractshttp.Context) {
		// MAINT-010: refusals are recorded with the correlation ID.
		corehttp.Audit(ctx, corecontracts.AuditEvent{Type: "access.request.rate_limited", Module: "access", Action: "request.rate_limited", Outcome: corecontracts.AuditDenied,
			ActorRealm: corecontracts.AuditAnonymous, SubjectKind: "route", SubjectLabel: ctx.Request().Method() + " " + ctx.Request().Path()})
		message := corehttp.Text(ctx, "access.too_many_attempts", nil)
		if corehttp.BackWithNotice(ctx, corehttp.ToneWarning, message) {
			return
		}
		if err := corehttp.FailedResponse(ctx, contractshttp.StatusTooManyRequests, message).Render(); err != nil {
			ctx.Request().Abort(contractshttp.StatusInternalServerError)
			return
		}
		ctx.Request().Abort(contractshttp.StatusTooManyRequests)
	}
	limiter.ForWithLimits("access.login", func(ctx contractshttp.Context) []contractshttp.Limit {
		peer := peerIP(ctx)
		email := strings.ToLower(strings.TrimSpace(ctx.Request().Input("email")))
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(peer+"\x00"+email)))
		limits := []contractshttp.Limit{
			limit.PerMinute(20).By("auth:login:ip:" + peer).Response(denied),
			limit.PerMinute(5).By("auth:login:identity:" + key).Response(denied),
		}
		// One account across all peers: slows distributed guessing. The budget
		// is generous so a third party cannot cheaply lock the owner out.
		if email != "" {
			limits = append(limits, limit.PerMinutes(15, 30).By("auth:login:account:"+AccountKey(ctx.Request().Host(), email)).Response(denied))
		}
		return limits
	})
	limiter.For("access.register", func(ctx contractshttp.Context) contractshttp.Limit {
		return limit.PerHour(5).By("auth:register:" + peerIP(ctx)).Response(denied)
	})
	// Own-account changes verify the current password; bound guessing per
	// signed-in session and peer (each new session needs a rate-limited
	// sign-in first).
	limiter.For("access.password", func(ctx contractshttp.Context) contractshttp.Limit {
		session := ""
		if ctx.Request().HasSession() {
			session = ctx.Request().Session().GetID()
		}
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(peerIP(ctx)+"\x00"+session)))
		return limit.PerMinute(5).By("auth:password:" + key).Response(denied)
	})
	// Second sign-in step: each held sign-in allows five codes and needs the
	// (rate-limited) password first; this bounds a peer across sign-ins.
	limiter.For("access.two_factor", func(ctx contractshttp.Context) contractshttp.Limit {
		return limit.PerMinute(30).By("auth:two-factor:" + peerIP(ctx)).Response(denied)
	})
	// Reset and verification emails and link redemption, per peer. Each
	// account also has its own issue limit (usecases.IssueLimit).
	limiter.For("access.recovery", func(ctx contractshttp.Context) contractshttp.Limit {
		return limit.PerMinutes(15, 20).By("auth:recovery:" + peerIP(ctx)).Response(denied)
	})
}
