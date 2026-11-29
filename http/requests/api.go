package requests

import contractshttp "github.com/goravel/framework/contracts/http"

type APIEmail struct {
	Email string `json:"email"`
}

// ParseAPIEmail projects the existing validated forgotten-password input.
func ParseAPIEmail(ctx contractshttp.Context) (APIEmail, error) {
	email, err := ParseEmail(ctx)
	return APIEmail{Email: email}, err
}

type APINewPassword struct {
	Password             string `json:"password"`
	PasswordConfirmation string `json:"password_confirmation"`
}

// ParseAPINewPassword keeps the existing confirmation and byte-limit checks.
func ParseAPINewPassword(ctx contractshttp.Context) (APINewPassword, error) {
	password, err := ParseNewPassword(ctx)
	if err != nil {
		return APINewPassword{}, err
	}
	return APINewPassword{Password: password, PasswordConfirmation: ctx.Request().Input("password_confirmation")}, nil
}

type APITwoFactorCode struct {
	Code string `json:"code"`
}

// ParseAPITwoFactorCode leaves authenticator/recovery-code validation to the
// existing TwoFactor.Verify operation, exactly as the handler did before.
func ParseAPITwoFactorCode(request contractshttp.ContextRequest) APITwoFactorCode {
	return APITwoFactorCode{Code: request.Input("code")}
}

// APIExternalUnlink names one of the caller's own single sign-on links.
type APIExternalUnlink struct {
	ProviderID string `json:"provider_id"`
	Subject    string `json:"subject"`
}
