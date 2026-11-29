package providers

import (
	"context"
	"embed"
	"io/fs"
	c "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/module"
)

//go:embed help_articles/*/*.md
var helpArticles embed.FS

func helpDefinitions() c.HelpDefinitions {
	d := c.HelpDefinitions{}
	d.Guides = append(d.Guides, c.HelpGuide{Key: "access.invite", RequiresAbilities: []string{"access.users.view", "access.users.invite"}, Module: "access", Ability: "access.users.create", Realm: "tenant", Audience: c.HelpAudience("tenant_admin"), Title: "access.help_invite_title", Steps: []c.HelpStep{
		{Key: "new", Path: "/admin/users", Title: "access.help_invite_title", Body: "access.help_invite_new", Placement: "auto", Advance: "navigate"},
		{Key: "save", Path: "/admin/users/create", Title: "access.help_invite_title", Body: "access.help_invite_save", Placement: "auto", Advance: "submit"},
	}})
	bodyinvite, _ := fs.Sub(helpArticles, "help_articles/invite")
	d.Articles = append(d.Articles, c.HelpArticle{Key: "access.invite", RequiresAbilities: []string{"access.users.view", "access.users.invite"}, Module: "access", Ability: "access.users.create", Realm: "tenant", Audience: c.HelpAudience("tenant_admin"), Title: "access.help_invite_title", Summary: "access.help_invite_body", Body: bodyinvite, Keywords: []string{"Invite a colleague and assign a role", "Inviter un collègue et attribuer un rôle"}})
	d.Tasks = append(d.Tasks, c.HelpTask{Key: "access.invite", RequiresAbilities: []string{"access.users.view", "access.users.invite"}, Ability: "access.users.create", Audience: c.HelpAudience("tenant_admin"), Title: "access.help_invite_title", Body: "access.help_invite_body", Href: "/admin/users", Guide: "access.invite", Order: 20, Done: helpCheck(c.HelpAudience("tenant_admin"), "access.users.create", helpInvite)})
	d.Guides = append(d.Guides, c.HelpGuide{Key: "access.mfa", Module: "access", Self: true, Realm: "tenant", Audience: c.HelpAudience("tenant_admin"), Title: "access.help_mfa_title", Steps: []c.HelpStep{
		{Key: "enrol", Path: "/account/two-factor", Title: "access.help_mfa_title", Body: "access.help_mfa_enrol", Placement: "auto", Advance: "submit"},
		{Key: "confirm", Path: "/account/two-factor", Title: "access.help_mfa_title", Body: "access.help_mfa_confirm", Placement: "auto", Advance: "submit"},
		{Key: "codes", Path: "/account/two-factor", Title: "access.help_mfa_title", Body: "access.help_mfa_codes", Placement: "auto", Advance: "next"},
	}})
	bodymfa, _ := fs.Sub(helpArticles, "help_articles/mfa")
	d.Articles = append(d.Articles, c.HelpArticle{Key: "access.mfa", Module: "access", Self: true, Realm: "tenant", Audience: c.HelpAudience("tenant_admin"), Title: "access.help_mfa_title", Summary: "access.help_mfa_body", Body: bodymfa, Keywords: []string{"Enable two-step verification", "Activer la vérification en deux étapes"}})
	d.Tasks = append(d.Tasks, c.HelpTask{Key: "access.mfa", Self: true, Audience: c.HelpAudience("tenant_admin"), Title: "access.help_mfa_title", Body: "access.help_mfa_body", Href: "/account/two-factor", Guide: "access.mfa", Order: 60, Done: helpCheck(c.HelpAudience("tenant_admin"), "", helpMfa)})
	d.Guides = append(d.Guides, c.HelpGuide{Key: "access.profile", Module: "access", Self: true, Realm: "tenant", Audience: c.HelpAudience("member"), Title: "access.help_profile_title", Steps: []c.HelpStep{
		{Key: "details", Path: "/account", Title: "access.help_profile_title", Body: "access.help_profile_details", Placement: "auto", Advance: "next"},
	}})
	bodyprofile, _ := fs.Sub(helpArticles, "help_articles/profile")
	d.Articles = append(d.Articles, c.HelpArticle{Key: "access.profile", Module: "access", Self: true, Realm: "tenant", Audience: c.HelpAudience("member"), Title: "access.help_profile_title", Summary: "access.help_profile_body", Body: bodyprofile, Keywords: []string{"Review your profile", "Vérifier votre profil"}})
	d.Tasks = append(d.Tasks, c.HelpTask{Key: "access.profile", Self: true, Audience: c.HelpAudience("member"), Title: "access.help_profile_title", Body: "access.help_profile_body", Href: "/account", Guide: "access.profile", Order: 10, Done: helpCheck(c.HelpAudience("member"), "", helpProfile)})
	for i := range d.Tasks {
		task := d.Tasks[i]
		original := task.Done
		required := append([]string{task.Ability}, task.RequiresAbilities...)
		d.Tasks[i].Done = func(ctx context.Context, a c.HelpActor) (bool, error) {
			if err := a.CheckContext(ctx, "access", task.Audience, required...); err != nil {
				return false, err
			}
			return original(ctx, a)
		}
	}

	return d
}

func registerHelp() { module.Help("access", helpDefinitions()) }

// Each callback rechecks its immutable authorization snapshot and detached scope
// before asking its owner for data. Errors remain pending in the Help service.
func helpCheck(audience c.HelpAudience, ability string, check func(context.Context, c.HelpActor) (bool, error)) func(context.Context, c.HelpActor) (bool, error) {
	return func(ctx context.Context, a c.HelpActor) (bool, error) {
		if err := a.CheckContext(ctx, "access", audience, ability); err != nil {
			return false, err
		}
		return check(ctx, a)
	}
}
