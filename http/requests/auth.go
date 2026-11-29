package requests

import (
	"context"
	corehttp "github.com/gorazana/core/http"
	"strings"

	contractshttp "github.com/goravel/framework/contracts/http"
	contractsvalidation "github.com/goravel/framework/contracts/validation"
	frameworkvalidation "github.com/goravel/framework/validation"

	"github.com/gorazana/defender/usecases"
)

type ValidationError struct {
	Fields map[string]string
	Old    map[string]any
}

func (e *ValidationError) Error() string {
	return "the given data was invalid"
}

type Login struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func ParseLogin(ctx contractshttp.Context) (Login, error) {
	validator, err := ctx.Request().Validate(map[string]any{
		"email":    "required|email|max:255",
		"password": "required",
	}, frameworkvalidation.PrepareForValidation(normalizeFields), corehttp.ValidationMessages(ctx, nil))
	if err != nil {
		return Login{}, err
	}
	if validator.Fails() {
		return Login{}, validationError(validator.Errors(), map[string]any{
			"email": ctx.Request().Input("email"),
		})
	}

	if len(ctx.Request().Input("password")) > MaxPasswordBytes {
		return Login{}, &ValidationError{Fields: map[string]string{"password": corehttp.Text(ctx, "access.the_password_must_not_exceed_72", nil)}, Old: map[string]any{"email": ctx.Request().Input("email")}}
	}
	return Login{
		Email:    ctx.Request().Input("email"),
		Password: ctx.Request().Input("password"),
	}, nil
}

type Register struct {
	Name                 string `json:"name"`
	Email                string `json:"email"`
	Password             string `json:"password"`
	PasswordConfirmation string `json:"password_confirmation"`
}

func ParseRegister(ctx contractshttp.Context) (Register, error) {
	validator, err := ctx.Request().Validate(map[string]any{
		"name":                  "required|string|max:100",
		"email":                 "required|email|max:255",
		"password":              "required|min:8|confirmed",
		"password_confirmation": "required",
	}, frameworkvalidation.PrepareForValidation(normalizeFields), passwordMessages(ctx, nil))
	if err != nil {
		return Register{}, err
	}

	input := Register{
		Name:                 strings.TrimSpace(ctx.Request().Input("name")),
		Email:                strings.ToLower(strings.TrimSpace(ctx.Request().Input("email"))),
		Password:             ctx.Request().Input("password"),
		PasswordConfirmation: ctx.Request().Input("password_confirmation"),
	}
	old := map[string]any{"name": input.Name, "email": input.Email}
	if validator.Fails() {
		return Register{}, validationError(validator.Errors(), old)
	}

	if len(input.Password) > MaxPasswordBytes {
		return Register{}, &ValidationError{Fields: map[string]string{"password": corehttp.Text(ctx, "access.the_password_must_not_exceed_72", nil)}, Old: old}
	}

	return input, nil
}

func (r Register) UseCaseInput() usecases.RegisterInput {
	return usecases.RegisterInput{
		Name:     r.Name,
		Email:    r.Email,
		Password: r.Password,
	}
}

func validationError(errors contractsvalidation.Errors, old map[string]any) error {
	return &ValidationError{Fields: fieldErrors([]string{"name", "email", "password", "password_confirmation"}, errors), Old: old}
}

func normalizeFields(_ context.Context, data contractsvalidation.Data) error {
	for _, field := range []string{"name", "email"} {
		value, exists := data.Get(field)
		if !exists {
			continue
		}
		text, ok := value.(string)
		if !ok {
			continue
		}
		if err := data.Set(field, strings.TrimSpace(text)); err != nil {
			return err
		}
	}

	return nil
}

// ParseEmail validates the forgotten-password form.
func ParseEmail(ctx contractshttp.Context) (string, error) {
	validator, err := ctx.Request().Validate(map[string]any{"email": "required|email|max:255"}, frameworkvalidation.PrepareForValidation(normalizeFields), corehttp.ValidationMessages(ctx, nil))
	if err != nil {
		return "", err
	}
	email := strings.ToLower(strings.TrimSpace(ctx.Request().Input("email")))
	if validator.Fails() {
		return "", validationError(validator.Errors(), map[string]any{"email": email})
	}
	return email, nil
}
