package controllers

import (
	"errors"

	contractshttp "github.com/goravel/framework/contracts/http"
	corecontracts "github.com/gorazana/core/contracts"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/http/middleware"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/usecases"
)

// RequiredPasswordPage asks a person holding a temporary password to choose
// their own (PWD-01). Everyone else goes on to their workspace.
func (c *Controller) RequiredPasswordPage(ctx contractshttp.Context) contractshttp.Response {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if !user.PasswordChangeRequired {
		return ctx.Response().Redirect(contractshttp.StatusSeeOther, loginDestination(ctx))
	}
	title := corehttp.Text(ctx, "access.choose_a_new_password", nil)
	return corehttp.SuccessResponse(ctx, map[string]any{"message": title, "reason": middleware.PasswordChangeReason}, corehttp.ResponseOptions{
		Component: "access/auth/RequiredPassword", Props: props.RecoveryPage{Action: middleware.PasswordChangePath, Valid: true, Name: user.Name, Email: user.Email},
		Frame: &corehttp.Frame{Title: title}, Form: "auth"})
}

// ChooseRequiredPassword replaces the temporary password with the person's
// own. The flag clears, other sessions end and this one stays signed in.
func (c *Controller) ChooseRequiredPassword(ctx contractshttp.Context) contractshttp.Response {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	back := corehttp.ResponseOptions{Redirect: middleware.PasswordChangePath, Namespace: "auth"}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	replacement, err := requests.ParseNewPassword(ctx)
	if err != nil {
		var validationError *requests.ValidationError
		if errors.As(err, &validationError) {
			back.Errors = validationError.Fields
			return corehttp.ValidationResponse(ctx, back)
		}
		return corehttp.ErrorResponse(ctx, err, back)
	}
	switch err := c.changePassword.ChooseRequired(ctx, user.ID, replacement); {
	case errors.Is(err, usecases.ErrPasswordChangeNotRequired):
		return ctx.Response().Redirect(contractshttp.StatusSeeOther, loginDestination(ctx))
	case errors.Is(err, usecases.ErrPasswordUnchanged):
		back.Errors = map[string]string{"password": corehttp.Text(ctx, "access.choose_a_password_different_from_the_temporary", nil)}
		return corehttp.ValidationResponse(ctx, back)
	case errors.Is(err, usecases.ErrInvalidCredentials):
		back.Errors = map[string]string{"password": corehttp.Text(ctx, "access.use_at_least_8_characters_that", nil)}
		return corehttp.ValidationResponse(ctx, back)
	case err != nil:
		return corehttp.ErrorResponse(ctx, err, back)
	}
	record(ctx, "account.password_changed", corecontracts.AuditSuccess, "account", user.ID, user.Email, []corecontracts.AuditChange{{Field: "password", After: "changed"}}, map[string]string{"temporary_replaced": "true"})
	// No "password changed" notice: replacing a temporary password is the
	// expected first step, made in this session, and the temporary password
	// was never the person's own.
	message := corehttp.Text(ctx, "access.your_password_was_changed", nil)
	corehttp.FlashStatus(ctx, message)
	return corehttp.SuccessResponse(ctx, props.APIMessage{Message: message}, corehttp.ResponseOptions{Redirect: loginDestination(ctx)})
}
