package controllers

import (
	"errors"
	"time"

	"github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/scope"

	contractshttp "github.com/goravel/framework/contracts/http"

	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/http/middleware"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/http/requests"
	"github.com/gorazana/defender/labels"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

type Controller struct {
	register       *usecases.Register
	login          *usecases.Login
	logout         *usecases.Logout
	currentUser    *usecases.CurrentUser
	changePassword *usecases.ChangePassword
	recovery       *usecases.Recovery
	devices        *usecases.Devices
	twoFactor      *usecases.TwoFactor
	avatars        usecases.Avatars
}

func NewController(register *usecases.Register, login *usecases.Login, logout *usecases.Logout, currentUser *usecases.CurrentUser, changePassword *usecases.ChangePassword, recovery *usecases.Recovery, devices *usecases.Devices, twoFactor *usecases.TwoFactor) *Controller {
	return &Controller{register: register, login: login, logout: logout, currentUser: currentUser, changePassword: changePassword, recovery: recovery, devices: devices, twoFactor: twoFactor}
}

func (c *Controller) LoginPage(ctx contractshttp.Context) contractshttp.Response {
	// A person who is already signed in has nothing to do here: "/" and
	// "/login" take them to the home of their own realm (the organisation's
	// workspace on its host, the platform's on the central host).
	if !corehttp.WantsJSON(ctx) {
		if id, err := signedIn(ctx); err == nil && id != 0 {
			return ctx.Response().Redirect(contractshttp.StatusFound, loginDestination(ctx))
		}
	}
	var options []contracts.SignInOption
	if service, e := facades.Resolve[contracts.SignInOptions](contracts.SignInOptionsBinding); e == nil {
		options, _ = service.Options(ctx.Context())
	}

	return corehttp.SuccessResponse(ctx, map[string]any{"message": corehttp.Text(ctx, "access.login", nil)}, corehttp.ResponseOptions{Component: "access/auth/Login", Props: props.AuthPage{SignInOptions: options, RegistrationEnabled: facades.Config().GetBool("access.registration_enabled")}, Frame: &corehttp.Frame{Title: corehttp.Text(ctx, "access.sign_in", nil)}, Form: "auth"})
}

func (c *Controller) RegisterPage(ctx contractshttp.Context) contractshttp.Response {
	if !facades.Config().GetBool("access.registration_enabled") {
		return corehttp.NotFoundResponse(ctx)
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"message": corehttp.Text(ctx, "access.register", nil)}, corehttp.ResponseOptions{Component: "access/auth/Register", Props: props.AuthPage{Registration: true}, Frame: &corehttp.Frame{Title: corehttp.Text(ctx, "access.create_account", nil)}, Form: "auth"})
}

func (c *Controller) Register(ctx contractshttp.Context) contractshttp.Response {
	if !facades.Config().GetBool("access.registration_enabled") {
		return corehttp.NotFoundResponse(ctx)
	}
	input, err := requests.ParseRegister(ctx)
	if err != nil {
		var validationError *requests.ValidationError
		if errors.As(err, &validationError) {
			return corehttp.ValidationResponse(ctx, corehttp.ResponseOptions{Redirect: "/register", Namespace: "auth", Old: validationError.Old, Errors: validationError.Fields})
		}
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "auth"})
	}

	// SEC-015: a new address and a registered one get the same answer; the
	// owner of a registered address is told by email instead.
	outcome, err := c.recovery.Register(ctx, c.register, input.UseCaseInput(), verifyMail(ctx), existingMail(ctx))
	if errors.Is(err, usecases.ErrInvalidCredentials) {
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnauthorized, corehttp.Text(ctx, "access.invalid_email_or_password", nil), corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "auth"})
	}
	if outcome.Created {
		record(ctx, "account.registered", corecontracts.AuditSuccess, "account", outcome.User.ID, outcome.User.Email, nil, nil)
	}
	message := corehttp.Text(ctx, "access.check_your_email_to_finish", nil)
	corehttp.FlashNotice(ctx, corehttp.ToneInfo, message)
	return corehttp.SuccessResponse(ctx, props.APIMessage{Message: message}, corehttp.ResponseOptions{Redirect: "/login"})
}

func (c *Controller) Login(ctx contractshttp.Context) contractshttp.Response {
	input, err := requests.ParseLogin(ctx)
	if err != nil {
		var validationError *requests.ValidationError
		if errors.As(err, &validationError) {
			return corehttp.ValidationResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth", Old: validationError.Old, Errors: validationError.Fields})
		}
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "auth"})
	}

	user, err := c.login.Execute(ctx, usecases.LoginInput{
		Email:    input.Email,
		Password: input.Password,
	})
	if errors.Is(err, usecases.ErrInvalidCredentials) {
		record(ctx, "session.sign_in_failed", corecontracts.AuditDenied, "account", 0, input.Email, nil, map[string]string{"reason": "invalid_credentials"})
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnauthorized, corehttp.Text(ctx, "access.invalid_email_or_password", nil), corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if errors.Is(err, usecases.ErrSecondFactorRequired) {
		if err := security.HoldSignIn(ctx, user.ID); err != nil {
			return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
		}
		if corehttp.WantsJSON(ctx) {
			return ctx.Response().Json(contractshttp.StatusAccepted, props.APITwoFactorRequired{Message: corehttp.Text(ctx, "access.enter_the_code_from_your_app", nil), TwoFactor: "/login/two-factor"})
		}
		return ctx.Response().Redirect(contractshttp.StatusSeeOther, "/login/two-factor")
	}
	if errors.Is(err, usecases.ErrAccountInactive) {
		// SEC-015: the same answer as a wrong password, so a sign-in never
		// reveals that an account exists or is deactivated or invited; the
		// audit trail keeps the reason.
		record(ctx, "session.sign_in_failed", corecontracts.AuditDenied, "account", 0, input.Email, nil, map[string]string{"reason": "account_inactive"})
		return corehttp.FailedResponse(ctx, contractshttp.StatusUnauthorized, corehttp.Text(ctx, "access.invalid_email_or_password", nil), corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "auth"})
	}

	record(ctx, "session.signed_in", corecontracts.AuditSuccess, "account", user.ID, user.Email, nil, nil)
	return corehttp.SuccessResponse(ctx, props.APIAuthentication{Data: user, Message: corehttp.Text(ctx, "access.login_successful", nil)}, corehttp.ResponseOptions{Redirect: loginDestination(ctx)})
}

func (c *Controller) Logout(ctx contractshttp.Context) contractshttp.Response {
	// Recorded first, while the session still names the actor.
	record(ctx, "session.signed_out", corecontracts.AuditSuccess, "account", 0, "", nil, nil)
	if err := c.logout.Execute(ctx); err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "auth"})
	}

	corehttp.ClearHistoryAfterRedirect(ctx)
	return corehttp.SuccessResponse(ctx, props.APIMessage{Message: corehttp.Text(ctx, "access.logout_successful", nil)}, corehttp.ResponseOptions{Redirect: "/login"})
}

func (c *Controller) CurrentUser(ctx contractshttp.Context) contractshttp.Response {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "auth"})
	}
	if corehttp.WantsJSON(ctx) {
		return corehttp.SuccessResponse(ctx, props.APICurrentUser{Data: user})
	}
	frame, err := corehttp.WorkspacePage(ctx, corehttp.WorkspacePageOptions{Title: corehttp.Text(ctx, "access.my_account", nil), Active: "account"})
	if err != nil {
		return corehttp.WorkspaceFailure(ctx, err)
	}
	pageProps := props.AccountPage{Name: user.Name, Email: user.Email, Roles: []props.AccountRoleView{}, Permissions: []props.AccountPermissionGroup{}, CanViewDashboard: facades.Gate(ctx).Allows("core.home.view", nil),
		Security: props.AccountSecurity{ExternalLinksURL: "/api/account/external-identities", EmailVerified: user.EmailVerifiedAt != nil, PasswordChangedAt: isoTime(user.PasswordChangedAt), LastSignInAt: isoTime(user.LastSignInAt),
			TwoFactor: user.TwoFactorAt != nil, TwoFactorURL: "/account/two-factor", TwoFactorRequired: security.EnrolmentRequired(ctx)}}
	registry, err := module.Of(facades.App())
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "account"})
	}
	if pageProps.CanViewDashboard {
		route, err := registry.NamedRoute("core.workspace.home")
		if err != nil {
			return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "account"})
		}
		pageProps.DashboardURL, err = route.Build(nil, nil)
		if err != nil {
			return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "account"})
		}
	}
	accountAPILinks(ctx, &pageProps.Security)
	if kind := scope.From(ctx).Actor.Kind; kind != scope.Support && kind != scope.Service {
		pageProps.AvatarUploadURL = "/account/avatar"
		if user.AvatarVersion != "" {
			route, err := registry.NamedRoute("access.account_avatar.show")
			if err != nil {
				return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "account"})
			}
			pageProps.AvatarURL, err = route.Build(module.Params{"version": user.AvatarVersion}, nil)
			if err != nil {
				return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "account"})
			}
			pageProps.AvatarRemoveURL = "/account/avatar/remove"
		}
	}
	if user.EmailVerifiedAt == nil {
		pageProps.Security.VerificationURL = "/account/verification"
	}
	if err := c.sessionViews(ctx, user.ID, &pageProps.Security); err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/", Namespace: "account"})
	}
	if !user.CreatedAt.IsZero() {
		pageProps.MemberSince = user.CreatedAt.UTC().Format("2 Jan 2006")
	}
	for _, role := range user.Roles {
		pageProps.Roles = append(pageProps.Roles, props.AccountRoleView{
			Name:        roleDisplayName(ctx, role.DisplayName, role.Name),
			Description: labels.RoleDescription(ctx, role.Name, role.Description),
		})
	}
	effective := user.EffectivePermissions()
	pageProps.PermissionCount = len(effective)
	for _, group := range groupPermissions(ctx, effective) {
		items := make([]props.AccountPermissionView, 0, len(group.Permissions))
		for _, permission := range group.Permissions {
			items = append(items, props.AccountPermissionView{Name: permission.Name, Description: permission.Description})
		}
		pageProps.Permissions = append(pageProps.Permissions, props.AccountPermissionGroup{Module: group.Module, Permissions: items})
	}
	return corehttp.SuccessResponse(ctx, map[string]any{"data": user}, corehttp.ResponseOptions{Component: "access/auth/Account", Props: pageProps, Frame: frame, Form: "account"})
}

// ChangePassword replaces the signed-in user's own password.
func (c *Controller) ChangePassword(ctx contractshttp.Context) contractshttp.Response {
	user, err := c.currentUser.Execute(ctx)
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "auth"})
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/account", Namespace: "account"})
	}
	back := corehttp.ResponseOptions{Redirect: "/account#password", Namespace: "account"}
	current, replacement, err := requests.ParseChangePassword(ctx)
	if err != nil {
		var validationError *requests.ValidationError
		if errors.As(err, &validationError) {
			back.Errors = validationError.Fields
			return corehttp.ValidationResponse(ctx, back)
		}
		return corehttp.ErrorResponse(ctx, err, back)
	}
	if err := c.changePassword.Execute(ctx, user.ID, current, replacement); err != nil {
		if errors.Is(err, usecases.ErrInvalidCredentials) {
			record(ctx, "account.password_changed", corecontracts.AuditDenied, "account", user.ID, user.Email, nil, map[string]string{"reason": "current_password_incorrect"})
			back.Errors = map[string]string{"current_password": corehttp.Text(ctx, "access.your_current_password_is_incorrect", nil)}
			return corehttp.ValidationResponse(ctx, back)
		}
		return corehttp.ErrorResponse(ctx, err, back)
	}
	record(ctx, "account.password_changed", corecontracts.AuditSuccess, "account", user.ID, user.Email, []corecontracts.AuditChange{{Field: "password", After: "changed"}}, nil)
	// A security notice: it cannot be switched off and reaches the person
	// by email too, in case someone else changed it.
	if notifier, err := facades.Resolve[corecontracts.Notifier](corecontracts.NotifierBinding); err == nil {
		_ = notifier.Notify(ctx, corecontracts.Notice{Type: "access.password_changed", Recipients: []uint{user.ID},
			DedupeKey: "password:" + time.Now().UTC().Format(time.RFC3339Nano)})
	}
	corehttp.FlashStatus(ctx, corehttp.Text(ctx, "access.your_password_was_changed", nil))
	return corehttp.SuccessResponse(ctx, map[string]any{"message": corehttp.Text(ctx, "access.your_password_was_changed", nil)}, corehttp.ResponseOptions{Redirect: "/account"})
}

func loginDestination(ctx contractshttp.Context) string {
	// A temporary password is replaced before anything else (PWD-01).
	if required, err := security.PasswordChangeRequired(ctx); err == nil && required {
		return middleware.PasswordChangePath
	}
	// The core.identity stage authenticated this request before it signed
	// in, so its scope still holds the anonymous actor. Decide for the actor
	// Defender's identity now reads from this session, the one the next
	// request carries; core's authz answers as it will there.
	if actor, err := (security.Identity{}).Authenticate(ctx, nil); err == nil {
		if allowed, err := authz.Allows(scope.WithActor(ctx.Context(), actor), "core.home.view"); err == nil && allowed {
			return "/dashboard"
		}
		return "/account"
	}
	if facades.Gate(ctx).Allows("core.home.view", nil) {
		return "/dashboard"
	}
	return "/account"
}
