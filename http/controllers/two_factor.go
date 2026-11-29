package controllers

import (
	"errors"
	"strings"
	"time"

	contractshttp "github.com/goravel/framework/contracts/http"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/support/qr"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

// Session keys for the enrolment in progress (encrypted secret) and the
// recovery codes shown once.
const (
	enrolmentKey      = "access_two_factor_enrolment"
	enrolmentOwnerKey = "access_two_factor_owner"
	codesKey          = "access_two_factor_codes"
)

func (c *Controller) TwoFactorChallengePage(ctx contractshttp.Context) contractshttp.Response {
	if security.HeldSignIn(ctx) == 0 {
		return ctx.Response().Redirect(contractshttp.StatusSeeOther, "/login")
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"message": corehttp.Text(ctx, "access.two_step_verification", nil)}, corehttp.ResponseOptions{Component: "access/auth/TwoFactorChallenge", Props: props.TwoFactorChallengePage{Action: "/login/two-factor"}, Frame: &corehttp.Frame{Title: corehttp.Text(ctx, "access.two_step_verification", nil)}, Form: "auth"})
}

// TwoFactorChallenge completes a held sign-in with an authenticator code
// or a recovery code.
func (c *Controller) TwoFactorChallenge(ctx contractshttp.Context) contractshttp.Response {
	start := corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"}
	held := security.HeldSignIn(ctx)
	if held == 0 {
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnauthorized, corehttp.Text(ctx, "access.sign_in_again_to_continue", nil), start)
	}
	input := requests.ParseAPITwoFactorCode(ctx.Request())
	method, err := c.twoFactor.Verify(ctx, held, input.Code)
	if errors.Is(err, usecases.ErrSecondFactorInvalid) {
		record(ctx, "session.sign_in_failed", corecontracts.AuditDenied, "account", held, "", nil, map[string]string{"reason": "second_factor"})
		if security.HeldExternalSignIn(ctx) {
			record(ctx, "sso.sign_in_failed", corecontracts.AuditDenied, "account", held, "", nil, map[string]string{"reason": "second_factor"})
		}
		if !security.FailHeldSignIn(ctx) {
			return corehttp.FailedResponse(ctx, contractshttp.StatusUnauthorized, corehttp.Text(ctx, "access.too_many_codes_sign_in_again", nil), start)
		}
		return corehttp.ValidationResponse(ctx, corehttp.ResponseOptions{Redirect: "/login/two-factor", Namespace: "auth", Errors: map[string]string{"code": corehttp.Text(ctx, "access.this_code_is_not_valid", nil)}})
	}
	if err != nil {
		security.ClearHeldSignIn(ctx)
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnauthorized, corehttp.Text(ctx, "access.sign_in_again_to_continue", nil), start)
	}
	external := security.HeldExternalSignIn(ctx)
	security.ClearHeldSignIn(ctx)
	resume := c.login.Resume
	if external {
		resume = c.login.ResumeExternal
	}
	user, err := resume(ctx, held)
	if err != nil {
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnauthorized, corehttp.Text(ctx, "access.sign_in_again_to_continue", nil), start)
	}
	record(ctx, "session.signed_in", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, map[string]string{"second_factor": method})
	if external {
		record(ctx, "sso.signed_in", corecontracts.AuditSuccess, "account", user.ID, "", nil, map[string]string{"second_factor": method})
	}
	if method == "recovery" {
		corehttp.FlashNotice(ctx, corehttp.ToneWarning, corehttp.Text(ctx, "access.you_used_a_recovery_code", nil))
	}
	return corehttp.SuccessResponse(ctx, props.APIAuthentication{Data: user, Message: corehttp.Text(ctx, "access.login_successful", nil)}, corehttp.ResponseOptions{Redirect: loginDestination(ctx)})
}

func qrRows(content string) []string {
	matrix, err := qr.Encode([]byte(content))
	if err != nil {
		return nil
	}
	rows := make([]string, len(matrix))
	for y, row := range matrix {
		var b strings.Builder
		for _, dark := range row {
			if dark {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		rows[y] = b.String()
	}
	return rows
}

func (c *Controller) signedIn(ctx contractshttp.Context) (*domain.User, contractshttp.Response) {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return nil, corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if err != nil {
		return nil, corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/account", Namespace: "account"})
	}
	return user, nil
}

// TwoFactorPage is the enrolment wizard, the codes shown once, and the
// management of an existing setup.
func (c *Controller) TwoFactorPage(ctx contractshttp.Context) contractshttp.Response {
	user, denied := c.signedIn(ctx)
	if denied != nil {
		return denied
	}
	session := ctx.Request().Session()
	binding, _ := session.Get(enrolmentOwnerKey).(string)
	if !security.EnrolmentMatches(ctx, user, binding) {
		session.Forget(enrolmentKey, codesKey, enrolmentOwnerKey)
	}
	page := props.TwoFactorPage{Step: "password", Required: security.PolicyApplies(ctx, user.ID), QR: []string{}, Codes: []string{}}
	enabled, left, err := c.twoFactor.Status(ctx, user.ID)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/account", Namespace: "account"})
	}
	switch codes, _ := session.Get(codesKey).(string); {
	case codes != "":
		session.Forget(codesKey)
		page.Step, page.Codes = "codes", strings.Split(codes, "\n")
	case enabled:
		page.Step, page.CodesLeft = "manage", left
	default:
		if user.ExternalOnly() {
			page.Step = "reauthenticate"
			if (security.ExternalEnrolment{}).Available(ctx, user) {
				page.Step = "external"
			}
			if options, err := facades.Resolve[corecontracts.SignInOptions](corecontracts.SignInOptionsBinding); err == nil {
				page.SignInOptions, _ = options.Options(ctx.Context())
			}
		}
		if encrypted, _ := session.Get(enrolmentKey).(string); encrypted != "" {
			if secret, err := (security.Secrets{}).Decrypt(encrypted); err == nil {
				if raw, err := domain.ParseTOTPSecret(secret); err == nil {
					page.Step, page.Secret = "scan", secret
					page.QR = qrRows(domain.TOTPURI(facades.Config().GetString("app.name"), user.Email, raw))
				}
			}
		}
	}
	frame, err := corehttp.WorkspacePage(ctx, corehttp.WorkspacePageOptions{Title: corehttp.Text(ctx, "access.two_step_verification", nil), Active: "account"})
	if err != nil {
		return corehttp.WorkspaceFailure(ctx, err)
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"step": page.Step}, corehttp.ResponseOptions{Component: "access/auth/TwoFactor", Props: page, Frame: frame, Form: "account"})
}

func passwordError(ctx contractshttp.Context, back corehttp.ResponseOptions) contractshttp.Response {
	back.Errors = map[string]string{"current_password": corehttp.Text(ctx, "access.your_current_password_is_incorrect", nil)}
	return corehttp.ValidationResponse(ctx, back)
}

// StartTwoFactor confirms the password and creates a secret to scan.
func (c *Controller) StartTwoFactor(ctx contractshttp.Context) contractshttp.Response {
	user, denied := c.signedIn(ctx)
	if denied != nil {
		return denied
	}
	back := corehttp.ResponseOptions{Redirect: "/account/two-factor", Namespace: "account"}
	enrolment, err := c.twoFactor.Begin(ctx, user.ID, ctx.Request().Input("current_password"))
	if errors.Is(err, usecases.ErrInvalidCredentials) {
		if user.ExternalOnly() {
			back.Errors = map[string]string{"current_password": corehttp.Text(ctx, "access.sso_enrolment_expired", nil)}
			return corehttp.ValidationResponse(ctx, back)
		}
		return passwordError(ctx, back)
	}
	if err != nil && !errors.Is(err, usecases.ErrTwoFactorEnabled) {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	if err == nil {
		encrypted, err := (security.Secrets{}).Encrypt(enrolment.Secret)
		if err != nil {
			return corehttp.ErrorResponse(ctx, err, back)
		}
		binding, err := security.EnrolmentBinding(ctx, user)
		if err != nil {
			return corehttp.ErrorResponse(ctx, err, back)
		}
		ctx.Request().Session().Put(enrolmentOwnerKey, binding)
		ctx.Request().Session().Put(enrolmentKey, encrypted)
	}
	return corehttp.SuccessResponse(ctx, map[string]any{}, back)
}

// ConfirmTwoFactor turns it on with a first code and shows recovery codes.
func (c *Controller) ConfirmTwoFactor(ctx contractshttp.Context) contractshttp.Response {
	user, denied := c.signedIn(ctx)
	if denied != nil {
		return denied
	}
	back := corehttp.ResponseOptions{Redirect: "/account/two-factor", Namespace: "account"}
	binding, _ := ctx.Request().Session().Get(enrolmentOwnerKey).(string)
	if !security.EnrolmentMatches(ctx, user, binding) {
		ctx.Request().Session().Forget(enrolmentKey, enrolmentOwnerKey)
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.start_again", nil), back)
	}
	encrypted, _ := ctx.Request().Session().Get(enrolmentKey).(string)
	secret, err := (security.Secrets{}).Decrypt(encrypted)
	if encrypted == "" || err != nil {
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.start_again", nil), back)
	}
	codes, err := c.twoFactor.Confirm(ctx, user.ID, secret, ctx.Request().Input("code"))
	if errors.Is(err, contracts.ErrTwoFactorEnabled) {
		ctx.Request().Session().Forget(enrolmentKey, enrolmentOwnerKey)
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.two_step_verification_is_on", nil), back)
	}
	if errors.Is(err, usecases.ErrSecondFactorInvalid) {
		back.Errors = map[string]string{"code": corehttp.Text(ctx, "access.this_code_is_not_valid", nil)}
		return corehttp.ValidationResponse(ctx, back)
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	ctx.Request().Session().Forget(enrolmentKey)
	ctx.Request().Session().Put(codesKey, strings.Join(codes, "\n"))
	record(ctx, "account.two_factor_enabled", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, nil)
	notifyTwoFactor(ctx, user.ID)
	return corehttp.SuccessResponse(ctx, map[string]any{"codes": codes}, back)
}

// RecoveryCodes replaces the recovery codes after the password.
func (c *Controller) RecoveryCodes(ctx contractshttp.Context) contractshttp.Response {
	user, denied := c.signedIn(ctx)
	if denied != nil {
		return denied
	}
	back := corehttp.ResponseOptions{Redirect: "/account/two-factor", Namespace: "account"}
	codes, err := c.twoFactor.NewCodes(ctx, user.ID, ctx.Request().Input("current_password"))
	if errors.Is(err, usecases.ErrInvalidCredentials) {
		return passwordError(ctx, back)
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	binding, err := security.EnrolmentBinding(ctx, user)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	ctx.Request().Session().Put(enrolmentOwnerKey, binding)
	ctx.Request().Session().Put(codesKey, strings.Join(codes, "\n"))
	record(ctx, "account.recovery_codes_replaced", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, nil)
	return corehttp.SuccessResponse(ctx, map[string]any{"codes": codes}, back)
}

// DisableTwoFactor turns it off after the password, unless required.
func (c *Controller) DisableTwoFactor(ctx contractshttp.Context) contractshttp.Response {
	user, denied := c.signedIn(ctx)
	if denied != nil {
		return denied
	}
	back := corehttp.ResponseOptions{Redirect: "/account/two-factor", Namespace: "account"}
	err := c.twoFactor.Disable(ctx, user.ID, ctx.Request().Input("current_password"), security.PolicyApplies(ctx, user.ID))
	if errors.Is(err, usecases.ErrInvalidCredentials) {
		return passwordError(ctx, back)
	}
	if errors.Is(err, usecases.ErrTwoFactorRequired) {
		return corehttp.FailedResponse(ctx, contractshttp.StatusConflict, corehttp.Text(ctx, "access.two_step_verification_is_required_here", nil), back)
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	record(ctx, "account.two_factor_disabled", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, nil)
	notifyTwoFactor(ctx, user.ID)
	corehttp.FlashStatus(ctx, corehttp.Text(ctx, "access.two_step_verification_is_off", nil))
	return corehttp.SuccessResponse(ctx, map[string]any{}, corehttp.ResponseOptions{Redirect: "/account#security"})
}

// notifyTwoFactor tells the person their sign-in protection changed.
func notifyTwoFactor(ctx contractshttp.Context, userID uint) {
	if notifier, err := facades.Resolve[corecontracts.Notifier](corecontracts.NotifierBinding); err == nil {
		_ = notifier.Notify(ctx, corecontracts.Notice{Type: "access.two_factor_changed", Recipients: []uint{userID}, DedupeKey: "two-factor:" + time.Now().UTC().Format(time.RFC3339Nano)})
	}
}
