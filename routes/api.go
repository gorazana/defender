package routes

import (
	"github.com/goravel/framework/contracts/route"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/http/controllers"
	accessmiddleware "github.com/gorazana/defender/http/middleware"
)

// Api registers JSON endpoints. These use the session cookie and CSRF protection.
func Api() {
	facades.Route().Prefix("/api").Middleware(corehttp.SecurityHeaders()).Group(func(router route.Router) {
		router.Middleware(accessmiddleware.Throttle("access.register")).Post("/register", accessHandler((*controllers.Controller).Register)).Name("access.api_registration.store")
		router.Middleware(accessmiddleware.Throttle("access.login")).Post("/login", accessHandler((*controllers.Controller).Login)).Name("access.api_login.store")
		router.Middleware(accessmiddleware.Throttle("access.two_factor")).Post("/login/two-factor", accessHandler((*controllers.Controller).TwoFactorChallenge)).Name("access.api_login_two_factor.store")
		router.Post("/logout", accessHandler((*controllers.Controller).Logout)).Name("access.api_logout.store")
		router.Middleware(accessmiddleware.Throttle("access.password")).Post(accessmiddleware.PasswordChangePath, accessHandler((*controllers.Controller).ChooseRequiredPassword)).Name("access.api_password_change.store")
		router.Get("/account/external-identities", controllers.ExternalLinks).Name("access.api_external_identities.index")
		router.Delete("/account/external-identities", controllers.UnlinkExternal).Name("access.api_external_identities.destroy")
		router.Get("/admin/users/{id}/external-identities", controllers.ExternalLinks).Name("access.api_user_external_identities.index")
		router.Get("/me", accessHandler((*controllers.Controller).CurrentUser)).Name("access.api_account.show")
		router.Middleware(accessmiddleware.Throttle("access.recovery")).Post("/forgot-password", accessHandler((*controllers.Controller).ForgotPassword)).Name("access.api_password_recovery.store")
		router.Middleware(accessmiddleware.Throttle("access.recovery")).Post("/reset-password/{token}", accessHandler((*controllers.Controller).ResetPassword)).Name("access.api_password_reset.update")
	})
}
