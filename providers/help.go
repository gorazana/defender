package providers

import (
	"embed"
	"io/fs"

	"github.com/goravel/framework/contracts/foundation"

	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/ui"
)

//go:embed help_articles/*/*.md
var helpArticles embed.FS

func registerHelp(app foundation.Application) {
	invite, _ := fs.Sub(helpArticles, "help_articles/invite")
	mfa, _ := fs.Sub(helpArticles, "help_articles/mfa")
	profile, _ := fs.Sub(helpArticles, "help_articles/profile")
	registrar := module.For(app, "access")
	ui.Help.Add(registrar,
		ui.HelpItem{Key: "access.invite", Title: "access.help_invite_title", Body: invite, Route: "access.users.index"},
		ui.HelpItem{Key: "access.mfa", Title: "access.help_mfa_title", Body: mfa, Route: "auth.account"},
		ui.HelpItem{Key: "access.profile", Title: "access.help_profile_title", Body: profile, Route: "auth.account"},
	)
	ui.RouteKeys.Add(registrar, ui.RouteKey{Key: "access.users.index", Route: "access.users.index"})
	pipeline.RouteRules.Add(registrar,
		pipeline.RouteRule{Method: "GET", Path: "/admin/users", Permission: "access.users.view"},
		pipeline.RouteRule{Method: "GET", Path: "/account", AnyActor: true},
	)
}
