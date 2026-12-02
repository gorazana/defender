package controllers

import (
	"context"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/settings"
	"github.com/gorazana/defender/http/props"
)

// accountAPILinks integrates the optional API capability into browser account
// props without changing the existing human /api/me response.
func accountAPILinks(ctx context.Context, security *props.AccountSecurity) {
	if _, err := facades.Resolve[corecontracts.APICredentials](corecontracts.APICredentialsBinding); err != nil {
		return
	}
	security.APIReferenceURL = "/api-reference"
	key := "api.platform_tokens.personal_enabled"
	if scope.From(ctx).Tenant != 0 {
		key = "api.tokens.personal_enabled"
	}
	if settings.Bool(ctx, key, false) {
		security.PersonalTokensURL = "/account/api-tokens"
	}
}
