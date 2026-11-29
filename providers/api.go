package providers

import (
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
)

func registerAPIOperations() {
	csrf := module.APIError{Status: 419, Description: "Session CSRF token required"}
	internal := module.APIError{Status: 500, Description: "Internal server error"}
	invalid := module.APIError{Status: 422, Description: "Invalid input"}
	unauthorized := module.APIError{Status: 401, Description: "Authentication or sign-in challenge required"}
	throttled := module.APIError{Status: 429, Description: "Too many attempts"}
	unavailable := module.APIError{Status: 503, Description: "Authentication rate-limit store unavailable"}
	module.APIOperations("access",
		module.APIOperation{Public: true, Method: "POST", Path: "/api/register", OperationID: "access.register", Summary: "Request account registration without disclosing address availability", Request: requests.Register{}, Response: props.APIMessage{}, Errors: []module.APIError{{Status: 404, Description: "Registration disabled"}, csrf, invalid, throttled, internal, unavailable}},
		module.APIOperation{Public: true, Method: "POST", Path: "/api/login", OperationID: "access.login", Summary: "Sign in or begin a two-factor challenge", Request: requests.Login{}, Response: props.APIAuthentication{}, Responses: []module.APIResponse{{Status: 202, Description: "Second factor required", Response: props.APITwoFactorRequired{}}}, Errors: []module.APIError{unauthorized, csrf, invalid, throttled, internal, unavailable}},
		module.APIOperation{Public: true, Method: "POST", Path: "/api/login/two-factor", OperationID: "access.login.two_factor", Summary: "Complete a held sign-in with an authenticator or recovery code", Request: requests.APITwoFactorCode{}, Response: props.APIAuthentication{}, Errors: []module.APIError{unauthorized, csrf, invalid, throttled, unavailable}},
		module.APIOperation{Public: true, Method: "POST", Path: "/api/logout", OperationID: "access.logout", Summary: "End the current session", Response: props.APIMessage{}, Errors: []module.APIError{csrf, internal}},
		// PWD-01: replaces a temporary password set by someone else; while it
		// is held, other session requests answer 403 password_change_required.
		module.APIOperation{Method: "POST", Path: "/api/password/change", OperationID: "access.password.change_required", Summary: "Replace a temporary password with one the signed-in person chooses", Request: requests.APINewPassword{}, Response: props.APIMessage{}, Errors: []module.APIError{unauthorized, csrf, invalid, throttled, internal, unavailable}},
		module.APIOperation{Method: "GET", Path: "/api/me", OperationID: "access.me", Summary: "Read the current signed-in human account", Response: props.APICurrentUser{}, Errors: []module.APIError{unauthorized, internal}},
		// Single sign-on links: session-only (no Ability), so bearer tokens are refused.
		module.APIOperation{Method: "GET", Path: "/api/account/external-identities", OperationID: "access.external_identities.list", Summary: "List the current account's single sign-on links", Response: props.APIExternalLinks{}, Errors: []module.APIError{unauthorized, {Status: 403, Description: "Not available to this principal"}, internal}},
		module.APIOperation{Method: "DELETE", Path: "/api/account/external-identities", OperationID: "access.external_identities.delete", Summary: "Remove one of the current account's single sign-on links", Request: requests.APIExternalUnlink{}, Status: 204, Errors: []module.APIError{unauthorized, {Status: 403, Description: "Unknown link or not available to this principal"}, {Status: 409, Description: "The tenant requires single sign-on and this is the last link"}, csrf, internal}},
		module.APIOperation{Method: "GET", Path: "/api/admin/users/{id}/external-identities", OperationID: "access.external_identities.user", Summary: "List an account's single sign-on links (requires access.users.view for another account)", Response: props.APIExternalLinks{}, Errors: []module.APIError{unauthorized, {Status: 403, Description: "Forbidden"}, {Status: 404, Description: "Invalid account identifier"}, internal}},
		module.APIOperation{Public: true, Method: "POST", Path: "/api/forgot-password", OperationID: "access.forgot_password", Summary: "Request a reset link without disclosing address availability", Request: requests.APIEmail{}, Response: props.APIMessage{}, Errors: []module.APIError{csrf, invalid, throttled, internal, unavailable}},
		module.APIOperation{Public: true, Method: "POST", Path: "/api/reset-password/{token}", OperationID: "access.reset_password", Summary: "Redeem a reset link and choose a replacement password", Request: requests.APINewPassword{}, Response: props.APIMessage{}, Errors: []module.APIError{csrf, invalid, throttled, internal, unavailable}},
	)
}
