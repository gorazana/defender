package routes

import (
	"github.com/goravel/framework/contracts/route"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/http/controllers"
	accessmiddleware "github.com/gorazana/defender/http/middleware"
)

// Web registers browser pages and native form endpoints.
func Web() {

	facades.Route().Middleware(corehttp.SecurityHeaders()).Group(func(router route.Router) {
		router.Get("/login", accessHandler((*controllers.Controller).LoginPage)).Name("access.login.show")
		router.Middleware(accessmiddleware.Throttle("access.login")).Post("/login", accessHandler((*controllers.Controller).Login)).Name("access.login.store")
		router.Get("/register", accessHandler((*controllers.Controller).RegisterPage)).Name("access.registration.create")
		router.Middleware(accessmiddleware.Throttle("access.register")).Post("/register", accessHandler((*controllers.Controller).Register)).Name("access.registration.store")
		router.Post("/logout", accessHandler((*controllers.Controller).Logout)).Name("access.logout.store")
		// PWD-01: a temporary password set by someone else is replaced here.
		router.Get(accessmiddleware.PasswordChangePath, accessHandler((*controllers.Controller).RequiredPasswordPage)).Name("access.password_change.show")
		router.Middleware(accessmiddleware.Throttle("access.password")).Post(accessmiddleware.PasswordChangePath, accessHandler((*controllers.Controller).ChooseRequiredPassword)).Name("access.password_change.store")
		router.Get("/account", accessHandler((*controllers.Controller).CurrentUser)).Name("access.account.show")
		router.Get("/account/avatar/{version}", accessHandler((*controllers.Controller).AccountAvatar)).Name("access.account_avatar.show")
		router.Post("/account/avatar", accessHandler((*controllers.Controller).UploadAccountAvatar)).Name("access.account_avatar.store")
		router.Post("/account/avatar/remove", accessHandler((*controllers.Controller).RemoveAccountAvatar)).Name("access.account_avatar.destroy")
		router.Middleware(accessmiddleware.Throttle("access.password")).Post("/account/password", accessHandler((*controllers.Controller).ChangePassword)).Name("access.account_password.update")
		router.Middleware(accessmiddleware.Throttle("access.recovery")).Post("/account/verification", accessHandler((*controllers.Controller).SendVerification)).Name("access.account_verification.store")
		router.Post("/account/sessions/revoke-others", accessHandler((*controllers.Controller).RevokeOtherSessions)).Name("access.account_sessions.revoke_others")
		router.Post("/account/sessions/{id}/revoke", accessHandler((*controllers.Controller).RevokeSession)).Name("access.account_sessions.revoke")
		router.Get("/invitation/{token}", accessHandler((*controllers.Controller).InvitationPage)).Name("access.invitations.show")
		router.Middleware(accessmiddleware.Throttle("access.recovery")).Post("/invitation/{token}", accessHandler((*controllers.Controller).AcceptInvitation)).Name("access.invitations.accept")
		router.Get("/login/two-factor", accessHandler((*controllers.Controller).TwoFactorChallengePage)).Name("access.login_two_factor.show")
		router.Middleware(accessmiddleware.Throttle("access.two_factor")).Post("/login/two-factor", accessHandler((*controllers.Controller).TwoFactorChallenge)).Name("access.login_two_factor.store")
		router.Get("/account/two-factor", accessHandler((*controllers.Controller).TwoFactorPage)).Name("access.account_two_factor.show")
		router.Middleware(accessmiddleware.Throttle("access.password")).Post("/account/two-factor/start", accessHandler((*controllers.Controller).StartTwoFactor)).Name("access.account_two_factor.start")
		router.Middleware(accessmiddleware.Throttle("access.password")).Post("/account/two-factor/confirm", accessHandler((*controllers.Controller).ConfirmTwoFactor)).Name("access.account_two_factor.confirm")
		router.Middleware(accessmiddleware.Throttle("access.password")).Post("/account/two-factor/recovery-codes", accessHandler((*controllers.Controller).RecoveryCodes)).Name("access.account_two_factor.recovery_codes")
		router.Middleware(accessmiddleware.Throttle("access.password")).Post("/account/two-factor/disable", accessHandler((*controllers.Controller).DisableTwoFactor)).Name("access.account_two_factor.disable")
		router.Get("/forgot-password", accessHandler((*controllers.Controller).ForgotPasswordPage)).Name("access.password_recovery.create")
		router.Middleware(accessmiddleware.Throttle("access.recovery")).Post("/forgot-password", accessHandler((*controllers.Controller).ForgotPassword)).Name("access.password_recovery.store")
		router.Get("/reset-password/{token}", accessHandler((*controllers.Controller).ResetPasswordPage)).Name("access.password_reset.edit")
		router.Middleware(accessmiddleware.Throttle("access.recovery")).Post("/reset-password/{token}", accessHandler((*controllers.Controller).ResetPassword)).Name("access.password_reset.update")
		router.Middleware(accessmiddleware.Throttle("access.recovery")).Get("/verify-email/{token}", accessHandler((*controllers.Controller).VerifyEmail)).Name("access.account_verification.verify")
	})

	// User administration. Every handler checks its own Gate ability.
	facades.Route().Prefix("/admin").Middleware(corehttp.SecurityHeaders()).Group(func(router route.Router) {
		router.Get("/users", adminHandler((*controllers.AdminController).Users)).Name("access.users.index")
		router.Get("/users/create", adminHandler((*controllers.AdminController).CreateUser)).Name("access.users.create")
		router.Get("/users/export", adminHandler((*controllers.AdminController).ExportUsers)).Name("access.users.export")
		router.Post("/users", adminHandler((*controllers.AdminController).StoreUser)).Name("access.users.store")
		router.Post("/users/bulk", adminHandler((*controllers.AdminController).BulkUsers)).Name("access.users.bulk")
		router.Get("/users/{id}", adminHandler((*controllers.AdminController).ShowUser)).Name("access.users.show")
		router.Get("/users/{id}/edit", adminHandler((*controllers.AdminController).EditUser)).Name("access.users.edit")
		router.Post("/users/{id}", adminHandler((*controllers.AdminController).UpdateUser)).Name("access.users.update")
		router.Post("/users/{id}/password", adminHandler((*controllers.AdminController).ResetUserPassword)).Name("access.users.password")
		router.Post("/users/{id}/status", adminHandler((*controllers.AdminController).UserStatus)).Name("access.users.status")
		router.Post("/users/{id}/invitation", adminHandler((*controllers.AdminController).ResendInvitation)).Name("access.users.invitation")
		router.Post("/users/{id}/two-factor/reset", adminHandler((*controllers.AdminController).ResetTwoFactor)).Name("access.users.reset_two_factor")
		router.Post("/users/{id}/delete", adminHandler((*controllers.AdminController).DeleteUser)).Name("access.users.destroy")
		router.Get("/users/{id}/people", adminHandler((*controllers.AdminController).SearchUserPeople)).Name("access.users.people")
		router.Post("/users/{id}/person", adminHandler((*controllers.AdminController).LinkUserPerson)).Name("access.users.person_link")
		router.Post("/users/{id}/person/create", adminHandler((*controllers.AdminController).CreateUserPerson)).Name("access.users.person_create")

		router.Get("/roles", adminHandler((*controllers.AdminController).Roles)).Name("access.roles.index")
		router.Get("/roles/create", adminHandler((*controllers.AdminController).CreateRole)).Name("access.roles.create")
		router.Get("/roles/export", adminHandler((*controllers.AdminController).ExportRoles)).Name("access.roles.export")
		router.Post("/roles/bulk", adminHandler((*controllers.AdminController).BulkRoles)).Name("access.roles.bulk")
		router.Post("/roles", adminHandler((*controllers.AdminController).StoreRole)).Name("access.roles.store")
		router.Get("/roles/{id}", adminHandler((*controllers.AdminController).ShowRole)).Name("access.roles.show")
		router.Get("/roles/{id}/edit", adminHandler((*controllers.AdminController).EditRole)).Name("access.roles.edit")
		router.Post("/roles/{id}", adminHandler((*controllers.AdminController).UpdateRole)).Name("access.roles.update")
		router.Post("/roles/{id}/delete", adminHandler((*controllers.AdminController).DeleteRole)).Name("access.roles.destroy")

		router.Get("/permissions", adminHandler((*controllers.AdminController).Permissions)).Name("access.permissions.index")
		router.Get("/permissions/export", adminHandler((*controllers.AdminController).ExportPermissions)).Name("access.permissions.export")
	})

}
