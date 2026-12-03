package providers

import (
	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/kernel/extension"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
)

// registerAPIRules carries the existing bearer decision table. A non-public
// route with no permission and no AnyActor requires the existing session path.
func registerAPIRules(r extension.Registrar) {
	pipeline.RouteRules.Add(r,
		pipeline.RouteRule{Public: true, Method: "POST", Path: "/api/register"},
		pipeline.RouteRule{Public: true, Method: "POST", Path: "/api/login"},
		pipeline.RouteRule{Public: true, Method: "POST", Path: "/api/login/two-factor"},
		pipeline.RouteRule{Public: true, Method: "POST", Path: "/api/logout"},
		pipeline.RouteRule{Method: "POST", Path: "/api/password/change"},
		pipeline.RouteRule{Method: "GET", Path: "/api/me"},
		pipeline.RouteRule{Method: "GET", Path: "/api/account/external-identities"},
		pipeline.RouteRule{Method: "DELETE", Path: "/api/account/external-identities"},
		pipeline.RouteRule{Method: "GET", Path: "/api/admin/users/{id}/external-identities"},
		pipeline.RouteRule{Public: true, Method: "POST", Path: "/api/forgot-password"},
		pipeline.RouteRule{Public: true, Method: "POST", Path: "/api/reset-password/{token}"},
	)
}

// Documentation remains owner-private until the API package's step 21. These
// values do not form a registry and are not used for authorization.
type apiDocument struct {
	method, path, operationID, summary string
	request, response                  any
	status                             int
	errors                             []apiError
	responses                          []apiResponse
}

type apiError struct {
	status      int
	description string
}
type apiResponse struct {
	status      int
	description string
	response    any
}

func apiDocumentation() []apiDocument {
	csrf := apiError{status: 419, description: "Session CSRF token required"}
	internal := apiError{status: 500, description: "Internal server error"}
	invalid := apiError{status: 422, description: "Invalid input"}
	unauthorized := apiError{status: 401, description: "Authentication or sign-in challenge required"}
	throttled := apiError{status: 429, description: "Too many attempts"}
	unavailable := apiError{status: 503, description: "Authentication rate-limit store unavailable"}
	return []apiDocument{
		{method: "POST", path: "/api/register", operationID: "access.register", summary: "Request account registration without disclosing address availability", request: requests.Register{}, response: props.APIMessage{}, errors: []apiError{{status: 404, description: "Registration disabled"}, csrf, invalid, throttled, internal, unavailable}},
		{method: "POST", path: "/api/login", operationID: "access.login", summary: "Sign in or begin a two-factor challenge", request: requests.Login{}, response: props.APIAuthentication{}, responses: []apiResponse{{status: 202, description: "Second factor required", response: props.APITwoFactorRequired{}}}, errors: []apiError{unauthorized, csrf, invalid, throttled, internal, unavailable}},
		{method: "POST", path: "/api/login/two-factor", operationID: "access.login.two_factor", summary: "Complete a held sign-in with an authenticator or recovery code", request: requests.APITwoFactorCode{}, response: props.APIAuthentication{}, errors: []apiError{unauthorized, csrf, invalid, throttled, unavailable}},
		{method: "POST", path: "/api/logout", operationID: "access.logout", summary: "End the current session", response: props.APIMessage{}, errors: []apiError{csrf, internal}},
		// PWD-01: replaces a temporary password set by someone else; while it
		// is held, other session requests answer 403 password_change_required.
		{method: "POST", path: "/api/password/change", operationID: "access.password.change_required", summary: "Replace a temporary password with one the signed-in person chooses", request: requests.APINewPassword{}, response: props.APIMessage{}, errors: []apiError{unauthorized, csrf, invalid, throttled, internal, unavailable}},
		{method: "GET", path: "/api/me", operationID: "access.me", summary: "Read the current signed-in human account", response: props.APICurrentUser{}, errors: []apiError{unauthorized, internal}},
		// Single sign-on links require a session; their route rules deny bearer credentials.
		{method: "GET", path: "/api/account/external-identities", operationID: "access.external_identities.list", summary: "List the current account's single sign-on links", response: props.APIExternalLinks{}, errors: []apiError{unauthorized, {status: 403, description: "Not available to this principal"}, internal}},
		{method: "DELETE", path: "/api/account/external-identities", operationID: "access.external_identities.delete", summary: "Remove one of the current account's single sign-on links", request: requests.APIExternalUnlink{}, status: 204, errors: []apiError{unauthorized, {status: 403, description: "Unknown link or not available to this principal"}, {status: 409, description: "The tenant requires single sign-on and this is the last link"}, csrf, internal}},
		{method: "GET", path: "/api/admin/users/{id}/external-identities", operationID: "access.external_identities.user", summary: "List an account's single sign-on links (requires access.users.view for another account)", response: props.APIExternalLinks{}, errors: []apiError{unauthorized, {status: 403, description: "Forbidden"}, {status: 404, description: "Invalid account identifier"}, internal}},
		{method: "POST", path: "/api/forgot-password", operationID: "access.forgot_password", summary: "Request a reset link without disclosing address availability", request: requests.APIEmail{}, response: props.APIMessage{}, errors: []apiError{csrf, invalid, throttled, internal, unavailable}},
		{method: "POST", path: "/api/reset-password/{token}", operationID: "access.reset_password", summary: "Redeem a reset link and choose a replacement password", request: requests.APINewPassword{}, response: props.APIMessage{}, errors: []apiError{csrf, invalid, throttled, internal, unavailable}},
	}
}
