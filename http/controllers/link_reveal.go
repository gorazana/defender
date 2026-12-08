package controllers

import (
	"encoding/json"
	"strconv"
	"time"

	contractshttp "github.com/goravel/framework/contracts/http"

	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"
)

// linkRevealFlash is the one-time session value holding a just-issued
// account link for the administrator's next users page (ADR-23 R62.1).
const linkRevealFlash = "access_link_reveal"

type revealedLink struct {
	Realm     string `json:"realm"`
	Name      string `json:"name"`
	Email     string `json:"email"`
	Purpose   string `json:"purpose"`
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at"`
	Mailed    bool   `json:"mailed"`
}

// realm names the account table of this request, so a link revealed on one
// host is never shown in another realm.
func realm(ctx contractshttp.Context) string {
	if tenant := scope.From(ctx).Tenant; tenant != 0 {
		return "tenant:" + strconv.FormatUint(uint64(tenant), 10)
	}
	return "landlord"
}

// linkBody is the JSON form of an issued link, for the issuing response
// only.
func linkBody(user *domain.User, link usecases.Link) map[string]any {
	return map[string]any{"account": user.ID, "purpose": string(security.LinkPurpose(link.Purpose)), "url": link.URL,
		"expires_at": link.Expires.UTC().Format(time.RFC3339), "mailed": link.Mailed}
}

// revealLink confirms a change that issued an account link. Browsers
// receive the link once through corehttp.FlashSecret, pulled by the next
// users page of this realm; JSON clients receive it in this response body
// only. It is never put in old input, errors, notices, logs or audit
// records.
func revealLink(ctx contractshttp.Context, status int, message, destination string, payload any, user *domain.User, link usecases.Link) contractshttp.Response {
	body := map[string]any{"message": message}
	if payload != nil {
		body["data"] = payload
	}
	if link.URL != "" {
		if corehttp.WantsJSON(ctx) {
			body["link"] = linkBody(user, link)
		} else if encoded, err := json.Marshal(revealedLink{Realm: realm(ctx), Name: user.Name, Email: user.Email, Purpose: string(security.LinkPurpose(link.Purpose)),
			URL: link.URL, ExpiresAt: link.Expires.UTC().Format(time.RFC3339), Mailed: link.Mailed}); err == nil {
			corehttp.FlashSecret(ctx, linkRevealFlash, string(encoded))
		}
	}
	corehttp.FlashStatus(ctx, message)
	if status == contractshttp.StatusCreated {
		return corehttp.CreatedResponse(ctx, body, corehttp.ResponseOptions{Redirect: destination})
	}
	return corehttp.SuccessResponse(ctx, body, corehttp.ResponseOptions{Redirect: destination})
}

// pullLinkReveal consumes the one-time link of this realm.
func pullLinkReveal(ctx contractshttp.Context) *props.LinkReveal {
	if corehttp.WantsJSON(ctx) {
		return nil
	}
	encoded := corehttp.PullSecret(ctx, linkRevealFlash)
	if encoded == "" {
		return nil
	}
	var value revealedLink
	if json.Unmarshal([]byte(encoded), &value) != nil || value.Realm != realm(ctx) || value.URL == "" {
		return nil
	}
	return &props.LinkReveal{Name: value.Name, Email: value.Email, Purpose: value.Purpose, URL: value.URL, ExpiresAt: value.ExpiresAt, Mailed: value.Mailed}
}
