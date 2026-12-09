package controllers

import (
	"errors"
	"io"
	"os"

	contractshttp "github.com/goravel/framework/contracts/http"
	corecontracts "github.com/gorazana/core/contracts"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/props"
	"github.com/gorazana/defender/usecases"
)

func (c *Controller) avatarOwner(ctx contractshttp.Context) (uint, contractshttp.Response) {
	userID, err := signedIn(ctx)
	if err != nil {
		return 0, corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "account"})
	}
	if kind := scope.From(ctx).Actor.Kind; kind == scope.Support || kind == scope.Service {
		return 0, corehttp.ForbiddenResponse(ctx)
	}
	return userID, nil
}

func (c *Controller) AccountAvatar(ctx contractshttp.Context) contractshttp.Response {
	userID, denied := c.avatarOwner(ctx)
	if denied != nil {
		return denied
	}
	version := ctx.Request().Route("version")
	avatar, err := c.avatars.Get(ctx, userID, version)
	if errors.Is(err, domain.ErrAvatarNotFound) {
		return corehttp.NotFoundResponse(ctx)
	}
	if err != nil {
		return corehttp.ErrorResponse(ctx, err, corehttp.ResponseOptions{Redirect: "/account", Namespace: "account"})
	}
	ctx.Response().Header("Cache-Control", "private, no-store").Header("X-Content-Type-Options", "nosniff").Header("Cross-Origin-Resource-Policy", "same-origin")
	return ctx.Response().Data(contractshttp.StatusOK, avatar.MediaType, avatar.Data)
}

func (c *Controller) UploadAccountAvatar(ctx contractshttp.Context) contractshttp.Response {
	userID, denied := c.avatarOwner(ctx)
	if denied != nil {
		return denied
	}
	file, err := ctx.Request().File("avatar")
	if err != nil {
		return avatarFailure(ctx, domain.ErrAvatarInvalid)
	}
	defer os.Remove(file.File())
	stream, err := os.Open(file.File())
	if err != nil {
		return avatarFailure(ctx, err)
	}
	defer stream.Close()
	data, err := io.ReadAll(io.LimitReader(stream, domain.MaxAvatarBytes+1))
	if err != nil {
		return avatarFailure(ctx, err)
	}
	if err := c.avatars.Replace(ctx, userID, data); err != nil {
		return avatarFailure(ctx, err)
	}
	record(ctx, "account.avatar_changed", corecontracts.AuditSuccess, "account", userID, "", nil, nil)
	corehttp.FlashStatus(ctx, corehttp.Text(ctx, "access.avatar_saved", nil))
	return corehttp.SuccessResponse(ctx, props.APIMessage{Message: corehttp.Text(ctx, "access.avatar_saved", nil)}, corehttp.ResponseOptions{Redirect: "/account#profile"})
}

func (c *Controller) RemoveAccountAvatar(ctx contractshttp.Context) contractshttp.Response {
	userID, denied := c.avatarOwner(ctx)
	if denied != nil {
		return denied
	}
	if err := c.avatars.Remove(ctx, userID); err != nil {
		return avatarFailure(ctx, err)
	}
	record(ctx, "account.avatar_removed", corecontracts.AuditSuccess, "account", userID, "", nil, nil)
	corehttp.FlashStatus(ctx, corehttp.Text(ctx, "access.avatar_removed", nil))
	return corehttp.SuccessResponse(ctx, props.APIMessage{Message: corehttp.Text(ctx, "access.avatar_removed", nil)}, corehttp.ResponseOptions{Redirect: "/account#profile"})
}

func avatarFailure(ctx contractshttp.Context, err error) contractshttp.Response {
	back := corehttp.ResponseOptions{Redirect: "/account#profile", Namespace: "account"}
	if errors.Is(err, domain.ErrAvatarInvalid) {
		back.Errors = map[string]string{"avatar": corehttp.Text(ctx, "access.avatar_invalid", nil)}
		return corehttp.ValidationResponse(ctx, back)
	}
	if errors.Is(err, contracts.ErrUserNotFound) {
		return corehttp.UnauthorizedResponse(ctx, corehttp.ResponseOptions{Redirect: "/login", Namespace: "account"})
	}
	return corehttp.ErrorResponse(ctx, err, back)
}

// WithAvatars keeps the controller's existing construction contract compatible.
func (c *Controller) WithAvatars(avatars usecases.Avatars) *Controller {
	c.avatars = avatars
	return c
}
