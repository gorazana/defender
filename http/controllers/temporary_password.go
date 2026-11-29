package controllers

import (
	"encoding/json"
	"strconv"

	contractshttp "github.com/goravel/framework/contracts/http"
	corecontracts "github.com/gorazana/core/contracts"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
)

// temporaryPasswordFlash is the one-time session value holding a generated
// password for the administrator's next users page.
const temporaryPasswordFlash = "access_temporary_password"

type temporaryPassword struct {
	user     *domain.User
	password string
}

type revealedPassword struct {
	Realm    string `json:"realm"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// realm names the account table of this request, so a value revealed on one
// host is never shown in another realm.
func realm(ctx contractshttp.Context) string {
	if scope, ok := corecontracts.TenantScopeFrom(ctx); ok {
		return "tenant:" + strconv.FormatUint(uint64(scope.TenantID), 10)
	}
	return "landlord"
}

// revealed confirms a change that generated a temporary password. Browsers
// receive it once through a session flash pulled by the next users page; JSON
// clients receive it in this response only. It is never put in old input,
// errors, notices, logs or audit records.
func revealed(ctx contractshttp.Context, status int, message, destination string, payload any, secret temporaryPassword) contractshttp.Response {
	body := map[string]any{"message": message}
	if payload != nil {
		body["data"] = payload
	}
	if secret.password != "" {
		if corehttp.WantsJSON(ctx) {
			body["temporary_password"] = secret.password
		} else if encoded, err := json.Marshal(revealedPassword{Realm: realm(ctx), Name: secret.user.Name, Email: secret.user.Email, Password: secret.password}); err == nil {
			corehttp.FlashSecret(ctx, temporaryPasswordFlash, string(encoded))
		}
	}
	corehttp.FlashStatus(ctx, message)
	if status == contractshttp.StatusCreated {
		return corehttp.CreatedResponse(ctx, body, corehttp.ResponseOptions{Redirect: destination})
	}
	return corehttp.SuccessResponse(ctx, body, corehttp.ResponseOptions{Redirect: destination})
}

// pullTemporaryPassword consumes the one-time value for this realm.
func pullTemporaryPassword(ctx contractshttp.Context) *props.OneTimeReveal {
	if corehttp.WantsJSON(ctx) {
		return nil
	}
	encoded := corehttp.PullSecret(ctx, temporaryPasswordFlash)
	if encoded == "" {
		return nil
	}
	var value revealedPassword
	if json.Unmarshal([]byte(encoded), &value) != nil || value.Realm != realm(ctx) || value.Password == "" {
		return nil
	}
	return &props.OneTimeReveal{Name: value.Name, Email: value.Email, Value: value.Password}
}
