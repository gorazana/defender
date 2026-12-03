package providers

import (
	"context"
	"fmt"
	"io/fs"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/contracts/audit"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/facades"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/core/http/pipeline"
	"github.com/gorazana/core/i18n"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/observe"
	"github.com/gorazana/core/ui"
	"github.com/gorazana/defender/access"
	accessconfig "github.com/gorazana/defender/config"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/documents"
	"github.com/gorazana/defender/domain"
	"github.com/gorazana/defender/gates"
	"github.com/gorazana/defender/http/controllers"
	"github.com/gorazana/defender/http/middleware"
	"github.com/gorazana/defender/security"
	"github.com/gorazana/defender/usecases"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/config"
	"github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/contracts/route"
)

const (
	ControllerBinding      = "access.controller"
	AdminControllerBinding = "access.admin_controller"
	// Compatibility aliases for applications upgrading from Defender v0.1.
	legacyLandlordAccountsBinding  = "access.landlord_accounts"
	legacyTenantAccountsBinding    = "access.tenant_accounts"
	legacyTenantPermissionsBinding = "access.member_permissions"
)

type AccessProvider struct {
	Permissions         []coresecurity.Permission
	LandlordPermissions []coresecurity.Permission
	Routes              []func(route.Router)
	// Catalogue holds resources/lang/<locale>.json, registered as "access".
	Catalogue fs.FS
}

func (*AccessProvider) Relationship() binding.Relationship {
	return binding.Relationship{
		Bindings: []string{
			contracts.UserRepositoryBinding,
			corecontracts.PermissionCheckerBinding,
			contracts.PasswordHasherBinding,
			contracts.SessionBinding,
			contracts.UserDirectoryBinding,
			contracts.RoleRepositoryBinding,
			contracts.PermissionRepositoryBinding,
			corecontracts.WorkspaceActorsBinding,
			corecontracts.CurrentIdentityBinding,
			corecontracts.TenantAccountsBinding,
			corecontracts.LandlordAccountsBinding,
			corecontracts.HelpTenantOwnerStatusBinding,
			corecontracts.ExternalIdentitiesBinding,
			corecontracts.TenantPermissionsBinding,
			corecontracts.PermissionDirectoryBinding,
			corecontracts.APIPermissionCatalogueBinding,
			corecontracts.MemberAccountsBinding,
			legacyLandlordAccountsBinding,
			legacyTenantAccountsBinding,
			legacyTenantPermissionsBinding,
			ControllerBinding,
			AdminControllerBinding,
		},
		Dependencies: []string{
			binding.Orm,
			binding.Hash,
			binding.Auth,
			binding.Session,
			binding.Log,
			binding.Gate,
			binding.View,
			binding.Route,
			binding.RateLimiter,
			corecontracts.WorkspaceRegistryBinding,
		},
	}
}

// Configure installs Access defaults before provider registration.
func (*AccessProvider) Configure(cfg config.Config) error {
	accessconfig.Register(cfg)
	return nil
}

// Register shares stateless adapters and the controller's immutable dependency graph.
// Every operation receives its request context as an argument; no request is retained.
func (p *AccessProvider) Register(app foundation.Application) {
	r := module.For(app, "access")
	ui.RouteKeys.Add(r,
		ui.RouteKey{Key: "auth.login", Route: "access.login.show"},
		ui.RouteKey{Key: "auth.logout", Route: "access.logout.store"},
		ui.RouteKey{Key: "auth.account", Route: "access.account.show"},
		ui.RouteKey{Key: "auth.register", Route: "access.registration.create"},
		ui.RouteKey{Key: "auth.password_change", Route: "access.password_change.show"},
		ui.RouteKey{Key: "auth.password_update", Route: "access.account_password.update"},
		ui.RouteKey{Key: "auth.password_recovery", Route: "access.password_recovery.create"},
	)

	// A temporary password chosen by someone else holds its owner on the
	// change page until they choose their own (PWD-01).
	pipeline.Middleware.Add(r, pipeline.Stage{When: pipeline.AfterSession, Handler: middleware.RequirePasswordChange(security.PasswordChangeRequired)})
	pipeline.BodyLimits.Add(r, pipeline.BodyLimit{Route: "POST /account/avatar", Bytes: domain.MaxAvatarBytes + (64 << 10)})
	observe.SensitiveKeys.Add(r, security.LogContextKeys()...)

	registerHelp()
	// Sign-in pages show the tenant of a tenant host (AuthLayout).
	mustRegisterHostTenantPages(app)
	app.Singleton(corecontracts.HelpTenantOwnerStatusBinding, func(foundation.Application) (any, error) { return repositories.HelpOwnerStatus{}, nil })
	registerAPIRules(r)
	i18n.Catalogues.Add(r, i18n.Catalogue{Namespace: "access", Files: p.Catalogue})
	module.SearchProviders("access", usersSearch())
	audit.Types.Add(r, controllers.AuditTypes...)
	registerNotifications(r)
	module.Settings("access",
		corecontracts.SettingDefinition{Key: security.TwoFactorRequiredSetting, Type: corecontracts.SettingBool, Default: "false",
			Scopes: []string{corecontracts.SettingPlatform, corecontracts.SettingTenant}, Update: "access.security_policy.manage"},
		corecontracts.SettingDefinition{Key: security.TwoFactorRolesSetting, Type: corecontracts.SettingString, Default: "", Max: 500,
			Scopes: []string{corecontracts.SettingPlatform, corecontracts.SettingTenant}, Update: "access.security_policy.manage"})
	app.Singleton(corecontracts.TenantPermissionsBinding, func(foundation.Application) (any, error) {
		return documents.MemberPermissions{Registered: func() ([]coresecurity.Permission, error) { return module.Current().TenantPermissionList() }}, nil
	})
	p.registerLifecycle(r)
	app.Singleton(corecontracts.CurrentIdentityBinding, func(app foundation.Application) (any, error) { return app.Make(contracts.SessionBinding) })
	app.Singleton(corecontracts.TenantAccountsBinding, func(app foundation.Application) (any, error) {
		passwords, err := resolve[contracts.PasswordHasher](app, contracts.PasswordHasherBinding)
		if err != nil {
			return nil, err
		}
		return &security.TenantAccounts{Passwords: passwords, Definitions: p.Permissions}, nil
	})
	app.Singleton(corecontracts.LandlordAccountsBinding, func(app foundation.Application) (any, error) {
		users, err := resolve[contracts.UserRepository](app, contracts.UserRepositoryBinding)
		if err != nil {
			return nil, err
		}
		return security.LandlordAccounts{Users: users}, nil
	})
	// Neutral contracts own the instances; aliases never create another provider.
	for _, alias := range []struct{ legacy, current string }{
		{legacyLandlordAccountsBinding, corecontracts.LandlordAccountsBinding},
		{legacyTenantAccountsBinding, corecontracts.TenantAccountsBinding},
		{legacyTenantPermissionsBinding, corecontracts.TenantPermissionsBinding},
	} {
		app.Singleton(alias.legacy, func(app foundation.Application) (any, error) { return app.Make(alias.current) })
	}
	app.Singleton(contracts.UserRepositoryBinding, func(foundation.Application) (any, error) {
		return repositories.NewUsers(), nil
	})
	app.Singleton(corecontracts.PermissionCheckerBinding, func(foundation.Application) (any, error) {
		return security.SupportChecker{Inner: repositories.NewAuthorization()}, nil
	})
	app.Singleton(corecontracts.MemberAccountsBinding, func(foundation.Application) (any, error) { return memberAccounts{}, nil })
	app.Singleton(corecontracts.PermissionDirectoryBinding, func(foundation.Application) (any, error) {
		return repositories.PermissionDirectory{}, nil
	})
	app.Singleton(corecontracts.APIPermissionCatalogueBinding, func(foundation.Application) (any, error) {
		return security.NewAPIGrantCatalogue(), nil
	})
	app.Singleton(contracts.PasswordHasherBinding, func(app foundation.Application) (any, error) {
		return security.NewPasswords(app.MakeHash())
	})
	app.Singleton(contracts.SessionBinding, func(foundation.Application) (any, error) {
		return &security.Sessions{}, nil
	})
	app.Singleton(contracts.UserDirectoryBinding, func(app foundation.Application) (any, error) {
		return app.Make(contracts.UserRepositoryBinding)
	})
	app.Singleton(contracts.RoleRepositoryBinding, func(foundation.Application) (any, error) {
		return repositories.NewRoles(), nil
	})
	app.Singleton(contracts.PermissionRepositoryBinding, func(foundation.Application) (any, error) {
		return repositories.NewPermissions(), nil
	})
	app.Singleton(corecontracts.WorkspaceActorsBinding, func(app foundation.Application) (any, error) {
		users, err := resolve[contracts.UserDirectory](app, contracts.UserDirectoryBinding)
		if err != nil {
			return nil, err
		}
		return security.SupportActors{Inner: repositories.NewWorkspaceActors(users)}, nil
	})
	app.Singleton(corecontracts.ExternalIdentitiesBinding, func(foundation.Application) (any, error) { return security.ExternalBridge{}, nil })
	app.Singleton(ControllerBinding, newController)
	app.Singleton(AdminControllerBinding, newAdminController)
}

// Boot integrates module resources before the application's routes are installed.
func (p *AccessProvider) Boot(app foundation.Application) {
	mustValidateRolePresets(app)
	security.RegisterMemberGuard(app.MakeAuth())
	p.mustInstallPermissions(app)
	middleware.RegisterRateLimiters(app.MakeRateLimiter())
	security.RequireEnrolment(app.MakeGate())
	if err := bootWorkspace(app); err != nil {
		panic(err)
	}
}

// mustRegisterHostTenantPages runs only during provider registration.
func mustRegisterHostTenantPages(app foundation.Application) {
	if err := corehttp.ShowHostTenantOn(app, "access/auth/"); err != nil {
		panic(err)
	}
}

// mustValidateRolePresets runs only at the provider boot boundary, after all
// contributors have registered their permissions and presets.
func mustValidateRolePresets(app foundation.Application) {
	registry, err := module.Of(app)
	if err != nil {
		panic(err)
	}
	if err := registry.Err(); err != nil {
		panic(err)
	}
	if _, err := access.Presets(registry); err != nil {
		panic(err)
	}
}

// resolve resolves a typed container binding.
func resolve[T any](app foundation.Application, key string) (T, error) {
	var zero T
	value, err := app.Make(key)
	if err != nil {
		return zero, err
	}
	typed, ok := value.(T)
	if !ok {
		return zero, fmt.Errorf("binding %s has unexpected type %T", key, value)
	}
	return typed, nil
}

func newAdminController(app foundation.Application) (any, error) {
	users, err := resolve[contracts.UserDirectory](app, contracts.UserDirectoryBinding)
	if err != nil {
		return nil, err
	}
	roles, err := resolve[contracts.RoleRepository](app, contracts.RoleRepositoryBinding)
	if err != nil {
		return nil, err
	}
	permissions, err := resolve[contracts.PermissionRepository](app, contracts.PermissionRepositoryBinding)
	if err != nil {
		return nil, err
	}
	passwords, err := resolve[contracts.PasswordHasher](app, contracts.PasswordHasherBinding)
	if err != nil {
		return nil, err
	}
	return controllers.NewAdminController(
		usecases.NewManageUsers(users, roles, permissions, passwords),
		usecases.NewManageRoles(users, roles, permissions),
		usecases.NewPermissionCatalogue(permissions),
		recovery(users.(contracts.UserRepository), users, passwords),
		twoFactor(users.(contracts.UserRepository), passwords),
	), nil
}

// bootWorkspace adds auth's administration apps and overview sources to the
// core launcher. Each is gated by the module's own declared permissions.
func bootWorkspace(app foundation.Application) error {
	registry, err := resolve[corecontracts.WorkspaceRegistry](app, corecontracts.WorkspaceRegistryBinding)
	if err != nil {
		return err
	}
	if err := registry.Register(corecontracts.WorkspaceApp{
		Key: controllers.WorkspaceKey, Name: "access.app_name", Icon: "accounts", Group: "organisation", Tone: "primary", Order: 55,
		Description: "access.app_description",
		Sections: []corecontracts.WorkspaceSection{
			{Key: "users", Label: "access.users", Glyph: "people", Href: "/admin/users", Ability: "access.users.view"},
			{Key: "roles", Label: "access.roles", Glyph: "roles", Href: "/admin/roles", Ability: "access.roles.view"},
			{Key: "permissions", Label: "access.permissions", Glyph: "permissions", Href: "/admin/permissions", Ability: "access.permissions.view"},
		},
	}); err != nil {
		return err
	}
	users, err := resolve[contracts.UserDirectory](app, contracts.UserDirectoryBinding)
	if err != nil {
		return err
	}
	roles, err := resolve[contracts.RoleRepository](app, contracts.RoleRepositoryBinding)
	if err != nil {
		return err
	}
	permissions, err := resolve[contracts.PermissionRepository](app, contracts.PermissionRepositoryBinding)
	if err != nil {
		return err
	}
	registry.AddInsights("access.users.view", repositories.NewUserInsights(users, corehttp.Text))
	registry.AddInsights("access.roles.view", repositories.CountInsight{Label: "access.insight_roles", Icon: "roles", Href: "/admin/roles", Order: 20, Count: func(ctx context.Context) (int64, error) {
		if scope.From(ctx).Tenant != 0 {
			_, r, _, _, err := repositories.NewMemberRepositories(ctx)
			if err != nil {
				return 0, err
			}
			return r.Count(ctx)
		}
		return roles.Count(ctx)
	}})
	registry.AddInsights("access.permissions.view", repositories.CountInsight{Label: "access.insight_permissions", Icon: "permissions", Href: "/admin/permissions", Order: 30, Count: func(ctx context.Context) (int64, error) {
		if scope.From(ctx).Tenant != 0 {
			_, _, p, _, err := repositories.NewMemberRepositories(ctx)
			if err != nil {
				return 0, err
			}
			return p.Count(ctx)
		}
		return permissions.Count(ctx)
	}})
	return nil
}

func newController(app foundation.Application) (any, error) {
	service, err := app.Make(contracts.UserRepositoryBinding)
	if err != nil {
		return nil, err
	}
	passwords, err := app.Make(contracts.PasswordHasherBinding)
	if err != nil {
		return nil, err
	}
	session, err := app.Make(contracts.SessionBinding)
	if err != nil {
		return nil, err
	}

	users := service.(contracts.UserRepository)
	hasher := passwords.(contracts.PasswordHasher)
	sessions := session.(contracts.Session)
	return controllers.NewController(
		usecases.NewRegister(users, hasher),
		usecases.NewLogin(users, hasher, sessions),
		usecases.NewLogout(sessions),
		usecases.NewCurrentUser(users, sessions),
		usecases.NewChangePassword(service.(contracts.UserDirectory), hasher, sessions),
		recovery(users, service.(contracts.UserDirectory), hasher),
		devices(),
		twoFactor(users, hasher),
	).WithAvatars(usecases.Avatars{Store: repositories.AccountStore{}}), nil
}

// twoFactor builds two-step verification for either realm.
func twoFactor(users contracts.UserRepository, passwords contracts.PasswordHasher) *usecases.TwoFactor {
	return &usecases.TwoFactor{Enrolment: security.ExternalEnrolment{}, Users: users, Passwords: passwords, Store: security.Store(), Secrets: security.Secrets{}, Issuer: facades.Config().GetString("app.name")}
}

// devices builds the own-sessions use case (realm-aware store).
func devices() *usecases.Devices {
	return &usecases.Devices{Store: security.Devices(), Current: security.CurrentDevice, Idle: sessionLifetime()}
}

// recovery builds the account link use case for either realm. The directory
// is no longer needed: links are redeemed by the token store in one
// transaction (PERF-F13); the parameter keeps the call sites unchanged.
func recovery(users contracts.UserRepository, _ contracts.UserDirectory, passwords contracts.PasswordHasher) *usecases.Recovery {
	return &usecases.Recovery{Users: users, Passwords: passwords, Mail: security.AccountMail{},
		Tokens: repositories.AccountStore{}, Detach: security.DetachAccountSend}
}

func (p *AccessProvider) mustInstallPermissions(app foundation.Application) {
	if err := p.bootPermissions(app); err != nil {
		panic(err)
	}
}

func (p *AccessProvider) bootPermissions(app foundation.Application) error {
	session, err := app.Make(contracts.SessionBinding)
	if err != nil {
		return err
	}
	checker, err := app.Make(corecontracts.PermissionCheckerBinding)
	if err != nil {
		return err
	}
	return gates.RegisterPermissions(app, app.MakeGate(), "access", p.Permissions,
		session.(contracts.Session), checker.(corecontracts.PermissionChecker), app.MakeLog())
}
