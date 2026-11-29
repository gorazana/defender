package middleware

import (
	"strings"

	contractshttp "github.com/goravel/framework/contracts/http"
	corehttp "github.com/gorazana/core/http"
)

// PasswordChangePath is the forced "Choose a new password" page and form.
const PasswordChangePath = "/password/change"

// PasswordChangeReason is the machine-readable reason JSON clients receive.
const PasswordChangeReason = "password_change_required"

// passwordChangeAllowed lists what a person holding a temporary password may
// still reach: the change page and its form, signing out and the sign-in
// pages (a held two-step challenge included). Static assets and probes never
// reach this middleware (core/http/pipeline).
var passwordChangeAllowed = map[string]bool{
	PasswordChangePath:          true,
	"/logout":                   true,
	"/login":                    true,
	"/login/two-factor":         true,
	"/api" + PasswordChangePath: true,
	"/api/logout":               true,
	"/api/login":                true,
	"/api/login/two-factor":     true,
}

// RequirePasswordChange holds a signed-in person whose password someone else
// set (a generated temporary password) until they choose their own: browser
// pages redirect to PasswordChangePath and JSON session requests answer 403
// with reason password_change_required. required resolves the realm's
// identity and flag; an error fails closed.
func RequirePasswordChange(required func(contractshttp.Context) (bool, error)) contractshttp.Middleware {
	return &passwordChange{required: required}
}

type passwordChange struct {
	required func(contractshttp.Context) (bool, error)
}

func (*passwordChange) Signature() string { return "access.password_change" }

func (m *passwordChange) Handle(ctx contractshttp.Context) {
	request := ctx.Request()
	if passwordChangeAllowed[strings.TrimRight(request.Path(), "/")] || passwordChangeAllowed[request.Path()] {
		request.Next()
		return
	}
	held, err := m.required(ctx)
	if err != nil {
		abort(ctx, corehttp.ErrorResponse(ctx, err), contractshttp.StatusInternalServerError)
		return
	}
	if !held {
		request.Next()
		return
	}
	if corehttp.WantsJSON(ctx) {
		abort(ctx, ctx.Response().Json(contractshttp.StatusForbidden, map[string]string{
			"message": corehttp.Text(ctx, "access.choose_a_new_password_first", nil),
			"reason":  PasswordChangeReason,
		}), contractshttp.StatusForbidden)
		return
	}
	abort(ctx, ctx.Response().Redirect(contractshttp.StatusSeeOther, PasswordChangePath), contractshttp.StatusSeeOther)
}

func abort(ctx contractshttp.Context, response contractshttp.Response, status int) {
	if err := response.Render(); err != nil {
		ctx.Request().Abort(contractshttp.StatusInternalServerError)
		return
	}
	ctx.Request().Abort(status)
}
