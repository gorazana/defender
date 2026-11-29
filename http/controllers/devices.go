package controllers

import (
	"errors"

	contractshttp "github.com/goravel/framework/contracts/http"

	corecontracts "github.com/gorazana/core/contracts"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/usecases"
)

func sessionView(s contracts.AccountSession, current string) props.AccountSessionView {
	view := props.AccountSessionView{ID: s.ID, Device: s.Device, Address: s.Address, StartedAt: isoTime(&s.CreatedAt), LastSeenAt: isoTime(&s.LastSeenAt),
		EndedAt: isoTime(s.EndedAt), Ended: s.EndedReason, Current: s.ID == current}
	if s.EndedAt == nil && !view.Current {
		view.RevokeURL = "/account/sessions/" + s.ID + "/revoke"
	}
	return view
}

// sessionViews fills the account page's sessions and sign-in history.
func (c *Controller) sessionViews(ctx contractshttp.Context, userID uint, security *props.AccountSecurity) error {
	open, history, current, err := c.devices.Overview(ctx, userID)
	if err != nil {
		return err
	}
	security.Sessions, security.History = []props.AccountSessionView{}, []props.AccountSessionView{}
	for _, s := range open {
		security.Sessions = append(security.Sessions, sessionView(s, current))
	}
	for _, s := range history {
		security.History = append(security.History, sessionView(s, current))
	}
	if len(open) > 1 {
		security.RevokeOthersURL = "/account/sessions/revoke-others"
	}
	return nil
}

// RevokeSession signs one of the person's other browsers out.
func (c *Controller) RevokeSession(ctx contractshttp.Context) contractshttp.Response {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	back := corehttp.ResponseOptions{Redirect: "/account#sessions", Namespace: "account"}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	err = c.devices.Revoke(ctx, user.ID, ctx.Request().Route("id"))
	if errors.Is(err, usecases.ErrSessionNotFound) {
		return corehttp.FailedResponse(ctx, contractshttp.StatusNotFound, corehttp.Text(ctx, "access.this_session_has_already_ended", nil), back)
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	record(ctx, "account.session_revoked", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, map[string]string{"sessions": "1"})
	message := corehttp.Text(ctx, "access.the_session_was_signed_out", nil)
	corehttp.FlashStatus(ctx, message)
	return corehttp.SuccessResponse(ctx, map[string]any{"message": message}, back)
}

// RevokeOtherSessions signs out every browser except this one.
func (c *Controller) RevokeOtherSessions(ctx contractshttp.Context) contractshttp.Response {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	back := corehttp.ResponseOptions{Redirect: "/account#sessions", Namespace: "account"}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	ended, err := c.devices.RevokeOthers(ctx, user.ID)
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	record(ctx, "account.session_revoked", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, map[string]string{"sessions": "others"})
	message := corehttp.Text(ctx, "access.other_sessions_were_signed_out", map[string]any{"count": ended})
	corehttp.FlashStatus(ctx, message)
	return corehttp.SuccessResponse(ctx, map[string]any{"message": message}, back)
}

func (c *Controller) InvitationPage(ctx contractshttp.Context) contractshttp.Response {
	token := ctx.Request().Route("token")
	page := props.RecoveryPage{Action: "/invitation/" + token}
	if user, err := c.recovery.Invitation(ctx, token); err == nil {
		page.Valid, page.Name, page.Email = true, user.Name, user.Email
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"message": corehttp.Text(ctx, "access.accept_your_invitation", nil)}, corehttp.ResponseOptions{Component: "access/auth/AcceptInvitation", Props: page, Frame: &corehttp.Frame{Title: corehttp.Text(ctx, "access.accept_your_invitation", nil)}, Form: "auth"})
}

// AcceptInvitation sets the invited person's password and signs them in.
func (c *Controller) AcceptInvitation(ctx contractshttp.Context) contractshttp.Response {
	token := ctx.Request().Route("token")
	back := corehttp.ResponseOptions{Redirect: "/invitation/" + token, Namespace: "auth"}
	password, err := requests.ParseNewPassword(ctx)
	if err != nil {
		var validationError *requests.ValidationError
		if errors.As(err, &validationError) {
			back.Errors = validationError.Fields
			return corehttp.ValidationResponse(ctx, back)
		}
		return corehttp.ErrorResponse(ctx, err, back)
	}
	user, err := c.recovery.Accept(ctx, token, password)
	if errors.Is(err, contracts.ErrTokenInvalid) {
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnprocessableEntity, corehttp.Text(ctx, "access.this_invitation_is_invalid_or_has_expired", nil), back)
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, back)
	}
	record(ctx, "account.invitation_accepted", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, nil)
	if err := c.login.Establish(ctx, user); err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	message := corehttp.Text(ctx, "access.welcome_your_account_is_ready", nil)
	corehttp.FlashStatus(ctx, message)
	return corehttp.SuccessResponse(ctx, map[string]any{"message": message}, corehttp.ResponseOptions{Redirect: loginDestination(ctx)})
}
