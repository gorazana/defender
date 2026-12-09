package controllers

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	ginengine "github.com/gin-gonic/gin"
	contractsfilesystem "github.com/goravel/framework/contracts/filesystem"
	contractshttp "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/foundation"
	goravelgin "github.com/goravel/gin"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/usecases"
)

// avatarIdentity stands in for core.identity: the request's scope actor.
type avatarIdentity struct {
	user *domain.User
	kind scope.ActorKind
}

func (identity *avatarIdentity) actor() scope.Actor {
	if identity.user == nil || identity.user.ID == 0 || !identity.user.Active() {
		return scope.Actor{}
	}
	kind := identity.kind
	if kind == scope.Anonymous {
		kind = scope.User
	}
	return scope.Actor{ID: scope.ActorID(identity.user.ID), Kind: kind}
}

// currentAvatarIdentity is the identity avatarTestContext signs requests in as.
var currentAvatarIdentity = &avatarIdentity{}

type avatarHTTPStore struct {
	user  *domain.User
	image domain.Avatar
	owner uint
}

func (s *avatarHTTPStore) Avatar(_ context.Context, id uint, version string) (domain.Avatar, error) {
	if id != s.owner || version != s.image.Version {
		return domain.Avatar{}, domain.ErrAvatarNotFound
	}
	return s.image, nil
}
func (s *avatarHTTPStore) ReplaceAvatar(_ context.Context, id uint, value domain.Avatar) error {
	s.owner, s.image = id, value
	s.user.AvatarVersion = value.Version
	return nil
}
func (s *avatarHTTPStore) RemoveAvatar(_ context.Context, id uint) error {
	s.owner = id
	s.image = domain.Avatar{}
	s.user.AvatarVersion = ""
	return nil
}

type avatarFileContract = contractsfilesystem.File
type avatarContextContract = contractshttp.Context

type avatarFile struct {
	avatarFileContract
	path string
}

func (f avatarFile) File() string { return f.path }

type avatarRequest struct {
	contractshttp.ContextRequest
	file string
}

func (r avatarRequest) File(string) (contractsfilesystem.File, error) {
	return avatarFile{path: r.file}, nil
}

type avatarContext struct {
	avatarContextContract
	file string
}

func (c avatarContext) Request() contractshttp.ContextRequest {
	return avatarRequest{ContextRequest: c.avatarContextContract.Request(), file: c.file}
}

func avatarTestContext(method, path, version string) (contractshttp.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	ctx, _ := ginengine.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(method, path, nil)
	ctx.Request.Header.Set("Accept", "application/json")
	ctx.Params = ginengine.Params{{Key: "version", Value: version}}
	request := goravelgin.NewContext(ctx)
	request.WithContext(scope.WithActor(request.Context(), currentAvatarIdentity.actor()))
	return request, recorder
}

func avatarTestApp(t *testing.T) *avatarIdentity {
	t.Helper()
	original := foundation.App
	app := fakes.App(t)
	foundation.App = app
	t.Cleanup(func() { foundation.App = original })
	identity := &avatarIdentity{}
	currentAvatarIdentity = identity
	t.Cleanup(func() { currentAvatarIdentity = &avatarIdentity{} })
	return identity
}

func TestAvatarHandlersRequireAnActiveHumanSession(t *testing.T) {
	identity := avatarTestApp(t)
	for _, test := range []struct {
		name   string
		id     uint
		kind   scope.ActorKind
		status string
		want   int
	}{
		{"anonymous", 0, scope.User, domain.StatusActive, http.StatusUnauthorized},
		{"inactive", 7, scope.User, domain.StatusInactive, http.StatusUnauthorized},
		{"support", 8, scope.Support, domain.StatusActive, http.StatusForbidden},
		{"service", 9, scope.Service, domain.StatusActive, http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			user := &domain.User{Base: coredomain.Base{ID: test.id}, Status: test.status}
			identity.user, identity.kind = user, test.kind
			c := &Controller{}
			for _, handler := range []func(contractshttp.Context) contractshttp.Response{c.AccountAvatar, c.UploadAccountAvatar, c.RemoveAccountAvatar} {
				ctx, response := avatarTestContext("POST", "/account/avatar", "version")
				if err := handler(ctx).Render(); err != nil {
					t.Fatal(err)
				}
				if response.Code != test.want {
					t.Fatalf("status=%d, want %d", response.Code, test.want)
				}
			}
		})
	}
}

func TestAvatarUploadReadAndRemovalUseTheSessionAccount(t *testing.T) {
	identity := avatarTestApp(t)
	user := &domain.User{Base: coredomain.Base{ID: 7}, Status: domain.StatusActive}
	identity.user = user
	store := &avatarHTTPStore{user: user}
	c := (&Controller{}).WithAvatars(usecases.Avatars{Store: store})
	var data bytes.Buffer
	invalid := filepath.Join(t.TempDir(), "not-an-image.png")
	if err := os.WriteFile(invalid, []byte("<svg/>"), 0600); err != nil {
		t.Fatal(err)
	}
	invalidCtx, invalidResponse := avatarTestContext("POST", "/account/avatar", "")
	if err := c.UploadAccountAvatar(avatarContext{avatarContextContract: invalidCtx, file: invalid}).Render(); err != nil {
		t.Fatal(err)
	}
	if invalidResponse.Code != http.StatusUnprocessableEntity || store.owner != 0 {
		t.Fatal("invalid image reached storage")
	}
	if err := png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "upload.png")
	if err := os.WriteFile(file, data.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, response := avatarTestContext("POST", "/account/avatar?user_id=8", "")
	if err := c.UploadAccountAvatar(avatarContext{avatarContextContract: ctx, file: file}).Render(); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || store.owner != 7 || user.AvatarVersion == "" {
		t.Fatalf("upload status=%d owner=%d", response.Code, store.owner)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary upload was retained")
	}
	ctx, response = avatarTestContext("GET", "/account/avatar/"+user.AvatarVersion, user.AvatarVersion)
	if err := c.AccountAvatar(ctx).Render(); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" || response.Header().Get("Cache-Control") != "private, no-store" || response.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("image status=%d headers=%v", response.Code, response.Header())
	}
	if _, err := png.Decode(bytes.NewReader(response.Body.Bytes())); err != nil {
		t.Fatal(err)
	}
	ctx, response = avatarTestContext("GET", "/account/avatar/someone-else", "someone-else")
	if err := c.AccountAvatar(ctx).Render(); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusNotFound {
		t.Fatal("foreign version was readable")
	}
	ctx, response = avatarTestContext("POST", "/account/avatar/remove", "")
	if err := c.RemoveAccountAvatar(ctx).Render(); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || user.AvatarVersion != "" || len(store.image.Data) != 0 {
		t.Fatal("removal retained the avatar")
	}
}
