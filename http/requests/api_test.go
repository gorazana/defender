package requests

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	contractshttp "github.com/goravel/framework/contracts/http"
	mockslog "github.com/goravel/framework/mocks/log"
	frameworkvalidation "github.com/goravel/framework/validation"
	goravelgin "github.com/goravel/gin"
	"github.com/stretchr/testify/mock"
)

type accountRequestContext = contractshttp.Context
type accountJSONContext struct {
	accountRequestContext
	request contractshttp.ContextRequest
}

func (c accountJSONContext) Request() contractshttp.ContextRequest { return c.request }

func accountJSON(t *testing.T, body string) contractshttp.Context {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body))
	ctx.Request.Header.Set("Content-Type", "application/json")
	native := goravelgin.NewContext(ctx)
	logger := mockslog.NewLog(t)
	logger.On("Error", mock.Anything).Maybe()
	return accountJSONContext{accountRequestContext: native, request: goravelgin.NewContextRequest(native, logger, frameworkvalidation.NewValidation())}
}

func requireValidation(t *testing.T, err error, field string) {
	t.Helper()
	var invalid *ValidationError
	if !errors.As(err, &invalid) || invalid.Fields[field] == "" {
		t.Fatalf("error = %#v; want validation field %s", err, field)
	}
}

func TestLoginAPIRequestPreservesValidationAndInput(t *testing.T) {
	for _, tc := range []struct{ name, body, field string }{
		{"default", `{}`, "email"},
		{"absent", ``, "email"},
		{"malformed", `{"email":`, "email"},
		{"invalid email", `{"email":"bad","password":"synthetic"}`, "email"},
		{"missing password", `{"email":"ada@example.test"}`, "password"},
	} {
		t.Run(tc.name, func(t *testing.T) { _, err := ParseLogin(accountJSON(t, tc.body)); requireValidation(t, err, tc.field) })
	}
	input, err := ParseLogin(accountJSON(t, `{"email":"ADA@example.test","password":" synthetic password "}`))
	if err != nil || input != (Login{Email: "ADA@example.test", Password: " synthetic password "}) {
		t.Fatalf("input=%#v error=%v", input, err)
	}
	_, err = ParseLogin(accountJSON(t, `{"email":"ada@example.test","password":"`+strings.Repeat("é", 37)+`"}`))
	requireValidation(t, err, "password")
}

func TestRegisterAPIRequestPreservesValidationAndNormalization(t *testing.T) {
	for _, tc := range []struct{ name, body, field string }{
		{"default", `{}`, "name"}, {"absent", ``, "name"}, {"malformed", `{"name":`, "name"},
		{"mismatched confirmation", `{"name":"Ada","email":"ada@example.test","password":"synthetic123","password_confirmation":"different"}`, "password_confirmation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRegister(accountJSON(t, tc.body))
			requireValidation(t, err, tc.field)
		})
	}
	input, err := ParseRegister(accountJSON(t, `{"name":" Ada ","email":" ADA@example.test ","password":"synthetic123","password_confirmation":"synthetic123"}`))
	if err != nil || input != (Register{Name: "Ada", Email: "ada@example.test", Password: "synthetic123", PasswordConfirmation: "synthetic123"}) {
		t.Fatalf("input=%#v error=%v", input, err)
	}
	password := strings.Repeat("é", 37)
	_, err = ParseRegister(accountJSON(t, `{"name":"Ada","email":"ada@example.test","password":"`+password+`","password_confirmation":"`+password+`"}`))
	requireValidation(t, err, "password")
}

func TestForgotPasswordAPIRequestPreservesEmailParser(t *testing.T) {
	for _, tc := range []struct{ name, body string }{{"default", `{}`}, {"absent", ``}, {"malformed", `{"email":`}, {"invalid", `{"email":"bad"}`}} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAPIEmail(accountJSON(t, tc.body))
			requireValidation(t, err, "email")
		})
	}
	input, err := ParseAPIEmail(accountJSON(t, `{"email":" ADA@example.test "}`))
	if err != nil || input.Email != "ada@example.test" {
		t.Fatalf("input=%#v error=%v", input, err)
	}
}

func TestResetPasswordAPIRequestPreservesPasswordParser(t *testing.T) {
	for _, tc := range []struct{ name, body, field string }{{"default", `{}`, "password"}, {"absent", ``, "password"}, {"malformed", `{"password":`, "password"}, {"short", `{"password":"short","password_confirmation":"short"}`, "password"}, {"mismatch", `{"password":"synthetic123","password_confirmation":"different"}`, "password_confirmation"}} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAPINewPassword(accountJSON(t, tc.body))
			requireValidation(t, err, tc.field)
		})
	}
	input, err := ParseAPINewPassword(accountJSON(t, `{"password":"synthetic123","password_confirmation":"synthetic123"}`))
	if err != nil || input != (APINewPassword{Password: "synthetic123", PasswordConfirmation: "synthetic123"}) {
		t.Fatalf("input=%#v error=%v", input, err)
	}
	password := strings.Repeat("é", 37)
	_, err = ParseAPINewPassword(accountJSON(t, `{"password":"`+password+`","password_confirmation":"`+password+`"}`))
	requireValidation(t, err, "password")
}

func TestTwoFactorAPIRequestPreservesRawCodeConversion(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"default", `{}`, ""}, {"absent", ``, ""}, {"malformed", `{"code":`, ""},
		{"valid", `{"code":"123456"}`, "123456"}, {"invalid unchanged", `{"code":" invalid code "}`, " invalid code "}, {"numeric conversion", `{"code":123456}`, "123456"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := accountJSON(t, tc.body).Request()
			got := ParseAPITwoFactorCode(request)
			if got.Code != tc.want || got.Code != request.Input("code") {
				t.Fatalf("code=%q want=%q", got.Code, tc.want)
			}
		})
	}
}
