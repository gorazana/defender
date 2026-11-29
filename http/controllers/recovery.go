package controllers

import (
	"errors"
	"time"

	contractshttp "github.com/goravel/framework/contracts/http"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

func isoTime(at *time.Time) string {
	if at == nil || at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

func resetMail(ctx contractshttp.Context) usecases.Compose  { return security.ResetMail(ctx) }
func verifyMail(ctx contractshttp.Context) usecases.Compose { return security.VerifyMail(ctx) }
func existingMail(ctx contractshttp.Context) usecases.Compose {
	return security.ExistingMail(ctx)
}

func (c *Controller) ForgotPasswordPage(ctx contractshttp.Context) contractshttp.Response {
	return corehttp.SuccessResponse(ctx, map[string]any{"message": corehttp.Text(ctx, "access.reset_your_password", nil)}, corehttp.ResponseOptions{Component: "access/auth/ForgotPassword", Props: props.RecoveryPage{Action: "/forgot-password"}, Frame: &corehttp.Frame{Title: corehttp.Text(ctx, "access.reset_your_password", nil)}, Form: "auth"})
}

// ForgotPassword answers every address the same way.
func (c *Controller) ForgotPassword(ctx contractshttp.Context) contractshttp.Response {
	input, err := requests.ParseAPIEmail(ctx)
	if err != nil {
		var validationError *requests.ValidationError
		if errors.As(err, &validationError) {
			return corehttp.ValidationResponse(ctx, corehttp.ResponseOptions{Redirect: "/forgot-password", Namespace: "auth", Old: validationError.Old, Errors: validationError.Fields})
		}
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/forgot-password", Namespace: "auth"})
	}
	if err := c.recovery.RequestReset(ctx, input.Email, resetMail(ctx)); err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/forgot-password", Namespace: "auth"})
	}
	record(ctx, "account.password_reset_requested", corecontracts.AuditSuccess, "account", 0, "", nil, nil)
	message := corehttp.Text(ctx, "access.if_an_account_uses_this_address", nil)
	corehttp.FlashNotice(ctx, corehttp.ToneInfo, message)
	return corehttp.SuccessResponse(ctx, props.APIMessage{Message: message}, corehttp.ResponseOptions{Redirect: "/login"})
}

func (c *Controller) ResetPasswordPage(ctx contractshttp.Context) contractshttp.Response {
	token := ctx.Request().Route("token")
	page := props.RecoveryPage{Action: "/reset-password/" + token, Valid: c.recovery.CheckReset(ctx, token) == nil}
	return corehttp.SuccessResponse(ctx, map[string]any{"message": corehttp.Text(ctx, "access.choose_a_new_password", nil)}, corehttp.ResponseOptions{Component: "access/auth/ResetPassword", Props: page, Frame: &corehttp.Frame{Title: corehttp.Text(ctx, "access.choose_a_new_password", nil)}, Form: "auth"})
}

func (c *Controller) ResetPassword(ctx contractshttp.Context) contractshttp.Response {
	token := ctx.Request().Route("token")
	back := corehttp.ResponseOptions{Redirect: "/reset-password/" + token, Namespace: "auth"}
	input, err := requests.ParseAPINewPassword(ctx)
	if err != nil {
		var validationError *requests.ValidationError
		if errors.As(err, &validationError) {
			back.Errors = validationError.Fields
			return corehttp.ValidationResponse(ctx, back)
		}
		return corehttp.ErrorResponse(ctx, err, back)
	}
	user, err := c.recovery.Reset(ctx, token, input.Password)
	if errors.Is(err, contracts.ErrTokenInvalid) {
		record(ctx, "account.password_reset", corecontracts.AuditDenied, "account", 0, "", nil, map[string]string{"reason": "invalid_link"})
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnprocessableEntity, corehttp.Text(ctx, "access.this_link_is_invalid_or_has_expired", nil), corehttp.ResponseOptions{Redirect: "/forgot-password", Namespace: "auth"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	record(ctx, "account.password_reset", corecontracts.AuditSuccess, "account", user.ID, user.Email, []corecontracts.AuditChange{{Field: "password", After: "changed"}}, nil)
	if notifier, err := facades.Resolve[corecontracts.Notifier](corecontracts.NotifierBinding); err == nil {
		_ = notifier.Notify(ctx, corecontracts.Notice{Type: "access.password_changed", Recipients: []uint{user.ID},
			DedupeKey: "password:" + time.Now().UTC().Format(time.RFC3339Nano)})
	}
	message := corehttp.Text(ctx, "access.your_password_was_reset", nil)
	corehttp.FlashStatus(ctx, message)
	return corehttp.SuccessResponse(ctx, props.APIMessage{Message: message}, corehttp.ResponseOptions{Redirect: "/login"})
}

// SendVerification emails the signed-in person a verification link.
func (c *Controller) SendVerification(ctx contractshttp.Context) contractshttp.Response {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/account"})
	}
	err = c.recovery.SendVerification(ctx, user, verifyMail(ctx))
	if errors.Is(err, usecases.ErrTooManyRequests) {
		return corehttp.FailedResponse(ctx, contractshttp.StatusTooManyRequests, corehttp.Text(ctx, "access.too_many_attempts", nil), corehttp.ResponseOptions{Redirect: "/account", Namespace: "account"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/account"})
	}
	message := corehttp.Text(ctx, "access.we_sent_a_verification_link", map[string]any{"email": user.Email})
	corehttp.FlashStatus(ctx, message)
	return corehttp.SuccessResponse(ctx, map[string]any{"message": message}, corehttp.ResponseOptions{Redirect: "/account"})
}

// VerifyEmail redeems a verification link.
func (c *Controller) VerifyEmail(ctx contractshttp.Context) contractshttp.Response {
	destination, namespace := "/login", "auth"
	if _, err := c.currentUser.Execute(ctx); err == nil {
		destination, namespace = "/account", "account"
	}
	user, err := c.recovery.Verify(ctx, ctx.Request().Route("token"))
	if errors.Is(err, contracts.ErrTokenInvalid) || errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnprocessableEntity, corehttp.Text(ctx, "access.this_link_is_invalid_or_has_expired", nil), corehttp.ResponseOptions{Redirect: destination, Namespace: namespace})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: destination})
	}
	record(ctx, "account.email_verified", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, nil)
	message := corehttp.Text(ctx, "access.your_email_address_is_verified", nil)
	corehttp.FlashStatus(ctx, message)
	return corehttp.SuccessResponse(ctx, map[string]any{"message": message}, corehttp.ResponseOptions{Redirect: destination})
}
