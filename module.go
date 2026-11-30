package defender

import (
	"bytes"
	"embed"
	"io/fs"

	"github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/contracts/http"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/config"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/http/middleware"
	"github.com/gorazana/defender/providers"
	"github.com/gorazana/defender/routes"
	"github.com/gorazana/defender/security"
)

//go:embed resources/lang/*.json
var lang embed.FS

//go:embed module.json
var packageManifest []byte

type packageDescriptor struct{ module.Definition }

func (packageDescriptor) PackageManifestData() []byte { return bytes.Clone(packageManifest) }

func Module() module.Module {
	catalogue, err := fs.Sub(lang, "resources/lang")
	if err != nil {
		panic(err)
	}
	definition := module.Definition{
		Key: "access", Catalogue: catalogueMetadata(), ConfigureFramework: config.Register,
		SensitiveContextKeys: security.LogContextKeys(),
		BodyLimits:           map[string]int64{"POST /account/avatar": domain.MaxAvatarBytes + (64 << 10)},
		// A temporary password set by someone else holds its owner on the
		// change page until they choose their own (PWD-01).
		AfterSession: func() []http.Middleware {
			return []http.Middleware{middleware.RequirePasswordChange(security.PasswordChangeRequired)}
		},
		Services: []foundation.ServiceProvider{
			&providers.AccessProvider{Catalogue: catalogue, Permissions: Permissions(), LandlordPermissions: Permissions(), Routes: []func(){routes.Web, routes.Api}},
			&providers.AccessReadSourcesProvider{},
			&providers.AccessDataProvider{},
			&providers.AccessPrivacyProvider{},
		},
	}
	return packageDescriptor{definition}
}
