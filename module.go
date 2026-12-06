package defender

import (
	"embed"
	"io/fs"

	"github.com/goravel/framework/contracts/route"
	"github.com/gorazana/core/module"
	"github.com/gorazana/defender/providers"
	"github.com/gorazana/defender/routes"
)

//go:embed resources/lang/*.json
var lang embed.FS

//go:embed module.json
var packageManifest []byte

type packageDescriptor struct{ module.Module }

var _ module.Upgrader = packageDescriptor{}

func Module() module.Module {
	// The constant subdirectory is embedded above and is a valid fs path.
	catalogue, _ := fs.Sub(lang, "resources/lang")
	return packageDescriptor{module.New(packageManifest,
		&providers.AccessProvider{Catalogue: catalogue, Permissions: Permissions(), Routes: []func(route.Router){routes.Web, routes.Api}},
		&providers.IdentityProvider{},
		&providers.PermissionsProvider{},
		&providers.CatalogueProvider{},
		&providers.AccountsProvider{},
		&providers.AccessReadSourcesProvider{},
		&providers.AccessDataProvider{},
		&providers.AccessPrivacyProvider{},
	)}
}
