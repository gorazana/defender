package controllers

import (
	"errors"
	"strconv"

	http "github.com/goravel/framework/contracts/http"
	core "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/http/props"
)

// ExternalLinks serves the caller or an explicitly authorized administration read.
func ExternalLinks(ctx http.Context) http.Response {
	service, e := facades.Resolve[contracts.ExternalIdentities](contracts.ExternalIdentitiesBinding)
	if e != nil {
		return corehttp.ErrorResponse(ctx, e)
	}
	var id uint
	if raw := ctx.Request().Route("id"); raw != "" {
		n, e := strconv.ParseUint(raw, 10, 64)
		if e != nil || n == 0 {
			return corehttp.NotFoundResponse(ctx)
		}
		id = uint(n)
	}
	if id != 0 {
		actor, e := signedIn(ctx)
		if e != nil {
			return corehttp.UnauthorizedResponse(ctx)
		}
		if id != actor && !facades.Gate(ctx).Allows("access.users.view", nil) {
			return corehttp.ForbiddenResponse(ctx)
		}
	}
	rows, e := service.Links(ctx, id)
	if e != nil {
		return externalFailure(ctx, e)
	}
	out := props.APIExternalLinks{Data: []props.APIExternalLink{}}
	for _, r := range rows {
		out.Data = append(out.Data, props.APIExternalLink{ProviderLabel: r.ProviderLabel, ProviderID: r.ProviderID, Subject: r.Subject, CreatedAt: r.CreatedAt})
	}
	return ctx.Response().Json(http.StatusOK, out)
}
func UnlinkExternal(ctx http.Context) http.Response {
	service, e := facades.Resolve[contracts.ExternalIdentities](contracts.ExternalIdentitiesBinding)
	if e != nil {
		return corehttp.ErrorResponse(ctx, e)
	}
	provider, subject := ctx.Request().Input("provider_id"), ctx.Request().Input("subject")
	if len(provider) > 64 || len(subject) > 255 || provider == "" || subject == "" {
		return externalFailure(ctx, contracts.ErrExternalIdentity)
	}
	if e = service.Unlink(ctx, provider, subject); e != nil {
		return externalFailure(ctx, e)
	}
	record(ctx, "sso.unlinked", core.AuditSuccess, "account", 0, "", nil, map[string]string{"provider_id": provider})
	return ctx.Response().NoContent()
}
func externalFailure(ctx http.Context, e error) http.Response {
	if errors.Is(e, contracts.ErrSSORequired) {
		return ctx.Response().Json(http.StatusConflict, http.Json{"error": "sso_required"})
	}
	if errors.Is(e, contracts.ErrExternalIdentity) {
		return corehttp.ForbiddenResponse(ctx)
	}
	return corehttp.ErrorResponse(ctx, e)
}
