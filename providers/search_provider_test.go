package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	frameworkaccess "github.com/goravel/framework/auth/access"
	contractsaccess "github.com/goravel/framework/contracts/auth/access"
	"github.com/goravel/framework/contracts/binding"
	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	contractsfoundation "github.com/goravel/framework/contracts/foundation"
	goravelgorm "github.com/goravel/framework/database/gorm"
	"github.com/goravel/framework/foundation"
	"github.com/goravel/sqlite"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/contracts/search"
	coredatabase "github.com/gorazana/core/database"
	coredomain "github.com/gorazana/core/domain"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/kernel/subject"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/module/manifest"
	"github.com/gorazana/core/subjects"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
)

type searchRoleLocaleKey struct{}
type searchRoleLocale struct{ language, label string }
type searchRoleTranslator map[string]map[string]string

func (t searchRoleTranslator) Lookup(ctx context.Context, key string, _ map[string]any) (string, bool) {
	locale := ctx.Value(searchRoleLocaleKey{}).(searchRoleLocale)
	text, ok := t[locale.language][strings.TrimPrefix(key, "access.")]
	return strings.ReplaceAll(text, "{tenantLabel}", locale.label), ok
}
func (t searchRoleTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	if text, ok := t.Lookup(ctx, key, params); ok {
		return text
	}
	return key
}
func (searchRoleTranslator) Messages(context.Context, ...string) map[string]string { return nil }

// The real search provider and tenant repositories read a disposable SQLite
// file. No provider boot, application migrations, or external services run.
type searchRoleORM struct {
	contractsorm.Orm
	db  *gormio.DB
	ctx context.Context
}

func (o searchRoleORM) Connection(string) contractsorm.Orm { return o }
func (o searchRoleORM) WithContext(ctx context.Context) contractsorm.Orm {
	o.ctx = ctx
	return o
}
func (searchRoleORM) Config() contractsdatabase.Config {
	return contractsdatabase.Config{Driver: "sqlite"}
}
func (o searchRoleORM) Query() contractsorm.Query {
	return goravelgorm.NewQuery(o.ctx, nil, o.Config(), o.db, sqlite.NewGrammar(nil, ""), nil, nil, nil, nil)
}

type searchRoleDatabases struct{}

func (searchRoleDatabases) TenantDatabase(ctx context.Context) (corecontracts.TenantDatabase, error) {
	tenant := scope.From(ctx).Tenant
	return corecontracts.TenantDatabase{Driver: "sqlite", TenantID: uint(tenant), Connection: "synthetic"}, nil
}

type searchPlatformDirectory struct {
	contracts.UserDirectory
	user      domain.User
	query     contracts.UserQuery
	searches  int
	searchErr error
	getErr    error
	gets      int
	ids       []uint
}

func (d *searchPlatformDirectory) Search(_ context.Context, query contracts.UserQuery) (contracts.UserPage, error) {
	d.query = query
	d.searches++
	return contracts.UserPage{Users: []domain.User{d.user}, Total: 1}, d.searchErr
}

func (d *searchPlatformDirectory) GetMany(_ context.Context, ids []uint) ([]domain.User, error) {
	d.gets++
	d.ids = slices.Clone(ids)
	if d.getErr != nil {
		return nil, d.getErr
	}
	if slices.Contains(ids, d.user.ID) {
		return []domain.User{d.user}, nil
	}
	return nil, nil
}

type searchRoleApp struct {
	contractsfoundation.Application
	orm        searchRoleORM
	translator searchRoleTranslator
	platform   *searchPlatformDirectory
}

func (a *searchRoleApp) MakeOrm() contractsorm.Orm { return a.orm }
func (a *searchRoleApp) Make(key any) (any, error) {
	switch key {
	case corecontracts.TenantDatabaseProviderBinding:
		return searchRoleDatabases{}, nil
	case corecontracts.TranslatorBinding:
		return a.translator, nil
	case contracts.UserDirectoryBinding:
		return a.platform, nil
	default:
		return a.Application.Make(key)
	}
}

func bindSearch(t *testing.T, app contractsfoundation.Application) *module.Registry {
	t.Helper()
	core := module.New([]byte(`{"schema":2,"key":"core","package":"` + manifest.CorePackage + `","version":"` + module.CoreVersion + `","core":"^` + module.CoreVersion + `","title":"Core","summary":"Search fixture"}`))
	access := module.New([]byte(`{"schema":2,"key":"access","package":"github.com/gorazana/defender","version":"0.6.0","core":"^` + module.CoreVersion + `","title":"Access","summary":"Search fixture"}`))
	registry := module.NewRegistry(core, access)
	module.Bind(app, registry)
	registry.Providers(app.MakeConfig())
	registerSearch(app)
	if err := registry.Finalize(); err != nil {
		t.Fatal(err)
	}
	return registry
}

func TestUsersSearchRoleLabelsTranslateOnlyTrustedDefaults(t *testing.T) {
	db, err := gormio.Open(sqlite.Open(filepath.Join(t.TempDir(), "search.sqlite")), &gormio.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	raw.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = raw.Close() })
	exec := func(statement string, values ...any) {
		t.Helper()
		if err := db.Exec(statement, values...).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range []string{
		`CREATE TABLE member_users(tenant_id INTEGER,id INTEGER,name TEXT,email TEXT,password TEXT,status TEXT,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_roles(tenant_id INTEGER,id INTEGER,name TEXT,display_name TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_permissions(tenant_id INTEGER,id INTEGER,name TEXT,module TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_role_user(tenant_id INTEGER,role_id INTEGER,user_id INTEGER)`,
		`CREATE TABLE member_permission_role(tenant_id INTEGER,permission_id INTEGER,role_id INTEGER)`,
		`CREATE TABLE member_permission_user(tenant_id INTEGER,permission_id INTEGER,user_id INTEGER)`,
		`INSERT INTO member_users(tenant_id,id,name,email,password,status) VALUES(7,11,'Synthetic account','reader@example.test','fixture-only','active')`,
		`INSERT INTO member_roles(tenant_id,id,name,display_name,description) VALUES(7,9,'owner','Tenant owner','Stored description')`,
		`INSERT INTO member_role_user(tenant_id,role_id,user_id) VALUES(7,9,11)`,
	} {
		exec(statement)
	}
	translations := searchRoleTranslator{}
	for _, language := range []string{"en", "fr"} {
		data, err := os.ReadFile(filepath.Join("..", "resources", "lang", language+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var catalogue map[string]string
		if err := json.Unmarshal(data, &catalogue); err != nil {
			t.Fatal(err)
		}
		translations[language] = catalogue
	}
	app := &searchRoleApp{Application: fakes.App(t), orm: searchRoleORM{db: db}, translator: translations, platform: &searchPlatformDirectory{}}
	gate := frameworkaccess.NewGate(t.Context())
	gate.Define("access.users.view", func(context.Context, map[string]any) contractsaccess.Response {
		return frameworkaccess.NewAllowResponse()
	})
	app.Instance(binding.Gate, gate)
	registry := bindSearch(t, app)
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
	provider, ok := search.Providers.Get(registry, UsersSearchName)
	if !ok {
		t.Fatal("account search was not registered")
	}
	accountSubjects, err := subjects.Of(app)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, language, label, role, stored, want string
		platform                                  bool
	}{
		{name: "configured English", language: "en", label: "Team", role: "owner", stored: "Tenant owner", want: "Team owner"},
		{name: "configured French", language: "fr", label: "Équipe", role: "owner", stored: "Tenant owner", want: "Responsable de votre Équipe"},
		{name: "next request vocabulary", language: "en", label: "Branch", role: "owner", stored: "Tenant owner", want: "Branch owner"},
		{name: "custom whitespace", language: "en", label: "Team", role: "owner", stored: "  Custom Tenant owner  ", want: "  Custom Tenant owner  "},
		{name: "custom lowercase", language: "en", label: "Team", role: "owner", stored: "tenant owner", want: "tenant owner"},
		{name: "custom placeholder", language: "en", label: "Team", role: "owner", stored: "Our {tenantLabel} owner", want: "Our {tenantLabel} owner"},
		{name: "empty keeps machine fallback", language: "en", label: "Team", role: "owner", stored: "", want: "owner"},
		{name: "unrelated role", language: "en", label: "Team", role: "other", stored: "Tenant owner", want: "Tenant owner"},
		{name: "platform raw title", language: "en", label: "Team", role: "owner", stored: "Tenant owner", want: "Tenant owner", platform: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), searchRoleLocaleKey{}, searchRoleLocale{tc.language, tc.label})
			ctx = scope.WithActor(ctx, scope.Actor{ID: 11, Kind: scope.User})
			wantSubject := subject.Ref{Module: "access", Type: "installation_account", ID: "11"}
			if !tc.platform {
				ctx = scope.WithTenant(ctx, 7)
				wantSubject.Type, wantSubject.Tenant = "tenant_account", 7
			}
			exec(`UPDATE member_roles SET name=?,display_name=? WHERE tenant_id=7 AND id=9`, tc.role, tc.stored)
			app.platform.user = domain.User{Base: coredomain.Base{ID: 11}, Name: "Synthetic account", Email: "reader@example.test", Status: domain.StatusActive, Roles: []domain.Role{{Name: tc.role, DisplayName: tc.stored}}}
			var before entities.MemberRole
			if err := db.Table("member_roles").Where("tenant_id=7 AND id=9").Take(&before).Error; err != nil {
				t.Fatal(err)
			}
			hits, err := provider.Search(ctx, search.Query{Text: "reader", Limit: 5})
			if err != nil || len(hits) != 1 {
				t.Fatalf("search hits = %+v, %v", hits, err)
			}
			result := hits[0]
			if result.Subject != wantSubject || result.Label != "Synthetic account" || result.Score != 0 {
				t.Fatalf("search identity changed: %+v", result)
			}
			wantDetail := "reader@example.test · access.status_active · " + tc.want
			if result.Detail != wantDetail {
				t.Errorf("preview detail = %q; want %q", result.Detail, wantDetail)
			}
			summaries, err := accountSubjects.Describe(ctx, result.Subject)
			if err != nil || len(summaries) != 1 || summaries[0].Ref != wantSubject || summaries[0].Label != "Synthetic account" || summaries[0].URL != "/admin/users/11" || !summaries[0].Exists {
				t.Fatalf("search subject summary changed: %+v, %v", summaries, err)
			}
			var after entities.MemberRole
			if err := db.Table("member_roles").Where("tenant_id=7 AND id=9").Take(&after).Error; err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) || app.platform.user.Roles[0].Name != tc.role || app.platform.user.Roles[0].DisplayName != tc.stored {
				t.Fatal("search presentation modified stored/raw role values")
			}
		})
	}
}

func TestUsersSearchDeclaresItsAccountKinds(t *testing.T) {
	app := fakes.App(t)
	registry := bindSearch(t, app)
	provider, found := search.Providers.Get(registry, UsersSearchName)
	if !found || provider.Name != "access.users" || provider.Permission != "access.users.view" || !slices.Equal(provider.Kinds, []string{"access.tenant_account", "access.installation_account"}) {
		t.Fatalf("search declaration = %+v, found %t", provider, found)
	}
	for _, kind := range provider.Kinds {
		typ, found := subject.Types.Get(registry, kind)
		if !found || typ.Label != "access.user" || typ.CanView == nil || typ.Resolve == nil {
			t.Fatalf("account subject %s is unavailable: %+v", kind, typ)
		}
	}
	for _, point := range []string{search.Providers.Name(), subject.Types.Name()} {
		for _, contribution := range registry.Contributions(point) {
			if contribution.Owner != "access" {
				t.Fatalf("%s contribution belongs to %s", point, contribution.Owner)
			}
		}
	}
}

func TestUsersSearchProjectsOrderedNonemptyValues(t *testing.T) {
	for _, tc := range []struct {
		name, email, status, want string
		roles                     []domain.Role
	}{
		{name: "active", email: "reader@example.test", status: domain.StatusActive, want: "reader@example.test · access.status_active"},
		{name: "inactive without email", status: domain.StatusInactive, want: "access.inactive"},
		{name: "roles in order", email: "reader@example.test", status: domain.StatusActive, roles: []domain.Role{{Name: "editor", DisplayName: "Editor"}, {Name: "reviewer"}}, want: "reader@example.test · access.status_active · Editor, reviewer"},
		{name: "stored whitespace", email: "  reader@example.test  ", status: domain.StatusActive, roles: []domain.Role{{Name: "editor", DisplayName: "  Custom  "}}, want: "  reader@example.test   · access.status_active ·   Custom  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := fakes.App(t)
			directory := &searchPlatformDirectory{user: domain.User{Base: coredomain.Base{ID: 11}, Name: "Synthetic account", Email: tc.email, Status: tc.status, Roles: tc.roles}}
			app.Instance(contracts.UserDirectoryBinding, directory)
			query := search.Query{Text: "reader", Limit: 5}
			hits, err := usersSearch(app).Search(t.Context(), query)
			if err != nil || len(hits) != 1 {
				t.Fatalf("search hits = %+v, %v", hits, err)
			}
			if hits[0].Subject != (subject.Ref{Module: "access", Type: "installation_account", ID: "11"}) || hits[0].Label != "Synthetic account" || hits[0].Detail != tc.want || hits[0].Score != 0 {
				t.Fatalf("search projection = %+v; want detail %q", hits[0], tc.want)
			}
			if directory.query != (contracts.UserQuery{Search: "reader", Sort: contracts.SortName, Page: 1, PerPage: 5}) {
				t.Fatalf("search query changed or retained a facet: %+v", directory.query)
			}
		})
	}
}

func TestAccountSubjectVisibilityKeepsGateAndRealmBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		tenant, refTenant             scope.TenantID
		typ, id                       string
		anonymous, deny, beforeDenied bool
		wantGate, wantReads, wantHits int
	}{
		{name: "allowed installation account", typ: "installation_account", id: "11", wantGate: 1, wantReads: 1, wantHits: 1},
		{name: "permission denied", typ: "installation_account", id: "11", deny: true, wantGate: 1},
		{name: "Gate before denial", typ: "installation_account", id: "11", beforeDenied: true},
		{name: "anonymous", typ: "installation_account", id: "11", anonymous: true},
		{name: "foreign tenant", typ: "tenant_account", id: "11", tenant: 7, refTenant: 8},
		{name: "tenant kind in installation", typ: "tenant_account", id: "11"},
		{name: "installation kind in tenant", typ: "installation_account", id: "11", tenant: 7, refTenant: 7},
		{name: "unknown kind", typ: "unknown", id: "11"},
		{name: "zero id", typ: "installation_account", id: "0"},
		{name: "negative id", typ: "installation_account", id: "-11"},
		{name: "name is not id", typ: "installation_account", id: "Synthetic account"},
		{name: "noncanonical id", typ: "installation_account", id: "011"},
		{name: "missing account", typ: "installation_account", id: "12", wantGate: 1, wantReads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := fakes.App(t)
			directory := &searchPlatformDirectory{user: domain.User{Base: coredomain.Base{ID: 11}, Name: "Synthetic account"}}
			app.Instance(contracts.UserDirectoryBinding, directory)
			gate := frameworkaccess.NewGate(t.Context())
			before, checked := 0, 0
			gate.Before(func(context.Context, string, map[string]any) contractsaccess.Response {
				before++
				if tc.beforeDenied {
					return frameworkaccess.NewDenyResponse("Two-step verification is required.")
				}
				return nil
			})
			gate.Define("access.users.view", func(ctx context.Context, _ map[string]any) contractsaccess.Response {
				checked++
				if scope.From(ctx).Actor.ID != 41 || scope.From(ctx).Tenant != tc.tenant {
					t.Fatal("Gate lost the trusted actor or tenant scope")
				}
				if tc.deny {
					return frameworkaccess.NewDenyResponse("Permission is required.")
				}
				return frameworkaccess.NewAllowResponse()
			})
			app.Instance(binding.Gate, gate)
			bindSearch(t, app)
			registry, err := subjects.Of(app)
			if err != nil {
				t.Fatal(err)
			}
			ctx := scope.WithTenant(t.Context(), tc.tenant)
			if !tc.anonymous {
				ctx = scope.WithActor(ctx, scope.Actor{ID: 41, Kind: scope.User})
			}
			ref := subject.Ref{Module: "access", Type: tc.typ, ID: tc.id, Tenant: tc.refTenant}
			summaries, err := registry.Describe(ctx, ref)
			if err != nil || len(summaries) != tc.wantHits || checked != tc.wantGate || directory.gets != tc.wantReads {
				t.Fatalf("summaries = %+v, error %v, Gate %d, reads %d", summaries, err, checked, directory.gets)
			}
			if tc.beforeDenied && before != 1 {
				t.Fatal("the existing Gate Before rule was bypassed")
			}
			if len(summaries) == 1 && (summaries[0].Ref != ref || summaries[0].URL != "/admin/users/11" || summaries[0].Label != "Synthetic account" || !summaries[0].Exists) {
				t.Fatalf("summary changed the account identity or link: %+v", summaries[0])
			}
		})
	}
}

func TestAccountSubjectFailuresKeepCausesAndDoNotReadAccounts(t *testing.T) {
	for _, duringGate := range []bool{false, true} {
		for _, cancel := range []bool{false, true} {
			t.Run(fmt.Sprintf("during_gate=%t/cancel=%t", duringGate, cancel), func(t *testing.T) {
				app := fakes.App(t)
				directory := &searchPlatformDirectory{}
				app.Instance(contracts.UserDirectoryBinding, directory)
				ctx, stop := context.WithCancel(scope.WithActor(t.Context(), scope.Actor{ID: 41, Kind: scope.User}))
				defer stop()
				ctx, failures := coredatabase.WithRequestFailures(ctx)
				cause := errors.New("private store detail")
				unavailable := errs.Wrap(cause, errs.Unavailable, "access.permissions.unavailable")
				fail := func() {
					if cancel {
						stop()
					} else {
						failures.Mark(unavailable)
					}
				}
				if !duringGate {
					fail()
				}
				checked := 0
				gate := frameworkaccess.NewGate(t.Context())
				gate.Define("access.users.view", func(context.Context, map[string]any) contractsaccess.Response {
					checked++
					fail()
					return frameworkaccess.NewDenyResponse("The service is temporarily unavailable.")
				})
				app.Instance(binding.Gate, gate)
				bindSearch(t, app)
				registry, err := subjects.Of(app)
				if err != nil {
					t.Fatal(err)
				}
				summaries, err := registry.Describe(ctx, subject.Ref{Module: "access", Type: "installation_account", ID: "11"})
				if len(summaries) != 0 || err == nil || directory.gets != 0 || (checked == 1) != duringGate {
					t.Fatalf("failed lookup returned accounts: %+v, %v, Gate %d, reads %d", summaries, err, checked, directory.gets)
				}
				if cancel {
					if !errors.Is(err, context.Canceled) || errs.KindOf(err) != errs.Timeout {
						t.Fatalf("cancellation classification changed: %v", err)
					}
				} else if err != unavailable || !errors.Is(err, cause) || strings.Contains(err.Error(), cause.Error()) {
					t.Fatalf("contextual unavailable cause changed or leaked: %v", err)
				}
			})
		}
	}
}

func TestAccountSubjectBatchesStableIDsAndOmitsMissingRows(t *testing.T) {
	app := fakes.App(t)
	directory := &searchPlatformDirectory{user: domain.User{Base: coredomain.Base{ID: 11}, Name: "Synthetic account"}}
	app.Instance(contracts.UserDirectoryBinding, directory)
	gate := frameworkaccess.NewGate(t.Context())
	gate.Define("access.users.view", func(context.Context, map[string]any) contractsaccess.Response {
		return frameworkaccess.NewAllowResponse()
	})
	app.Instance(binding.Gate, gate)
	bindSearch(t, app)
	registry, err := subjects.Of(app)
	if err != nil {
		t.Fatal(err)
	}
	ctx := scope.WithActor(t.Context(), scope.Actor{ID: 41, Kind: scope.User})
	refs := []subject.Ref{{Module: "access", Type: "installation_account", ID: "12"}, {Module: "access", Type: "installation_account", ID: "11"}}
	summaries, err := registry.Describe(ctx, refs...)
	if err != nil || len(summaries) != 1 || summaries[0].Ref != refs[1] || directory.gets != 1 || !slices.Equal(directory.ids, []uint{12, 11}) {
		t.Fatalf("batched summaries = %+v, %v; reads %d, IDs %v", summaries, err, directory.gets, directory.ids)
	}
	cause := errors.New("private directory failure")
	directory.getErr = errs.Wrap(cause, errs.Unavailable, "access.directory.unavailable")
	summaries, err = registry.Describe(ctx, refs...)
	if len(summaries) != 0 || err != directory.getErr || !errors.Is(err, cause) || strings.Contains(err.Error(), cause.Error()) {
		t.Fatalf("directory failure changed or leaked: %+v, %v", summaries, err)
	}
}

func TestAccountSubjectRequiresItsHealthyRegistryAndGate(t *testing.T) {
	for _, missing := range []string{"registry", "invalid registry", "Gate", "nil Gate", "wrong Gate", "failed Gate"} {
		t.Run(missing, func(t *testing.T) {
			var app contractsfoundation.Application = fakes.App(t)
			if missing == "registry" {
				app = &foundation.Application{Container: foundation.NewContainer()}
			} else {
				bindSearch(t, app)
			}
			cause := errors.New("private Gate factory failure")
			wantCode := "access.integration.unavailable"
			switch missing {
			case "registry":
				wantCode = "core.modules.unavailable"
			case "invalid registry":
				wantCode = "core.modules.unavailable"
				subject.Types.Add(module.For(app, "access"), subject.Type{Kind: TenantAccountKind})
			case "nil Gate":
				app.Instance(binding.Gate, (*frameworkaccess.Gate)(nil))
			case "wrong Gate":
				app.Instance(binding.Gate, struct{}{})
			case "failed Gate":
				app.Bind(binding.Gate, func(contractsfoundation.Application) (any, error) { return nil, cause })
			}
			directory := &searchPlatformDirectory{}
			app.Instance(contracts.UserDirectoryBinding, directory)
			ctx := scope.WithActor(t.Context(), scope.Actor{ID: 41, Kind: scope.User})
			allowed, err := accountSubject(app, InstallationAccountKind).CanView(ctx, subject.Ref{Module: "access", Type: "installation_account", ID: "11"})
			if allowed || !errs.Is(err, wantCode) || errs.KindOf(err) != errs.Unavailable || directory.gets != 0 {
				t.Fatalf("missing %s allowed a read: %t, %v, reads %d", missing, allowed, err, directory.gets)
			}
			if missing == "failed Gate" && (!errors.Is(err, cause) || strings.Contains(err.Error(), cause.Error())) {
				t.Fatalf("Gate factory cause changed or leaked: %v", err)
			}
		})
	}
}

func TestAccountSearchAndSubjectsUseTheirOwningApplication(t *testing.T) {
	previous := foundation.App
	foreign := fakes.App(t)
	foreignDirectory := &searchPlatformDirectory{user: domain.User{Base: coredomain.Base{ID: 11}, Name: "Foreign account"}}
	foreign.Instance(contracts.UserDirectoryBinding, foreignDirectory)
	foundation.App = foreign
	t.Cleanup(func() { foundation.App = previous })
	ctx := scope.WithActor(t.Context(), scope.Actor{ID: 41, Kind: scope.User})
	for _, tc := range []struct {
		name    string
		allowed bool
	}{{"First account", true}, {"Second account", false}} {
		app := fakes.App(t)
		directory := &searchPlatformDirectory{user: domain.User{Base: coredomain.Base{ID: 11}, Name: tc.name}}
		app.Instance(contracts.UserDirectoryBinding, directory)
		gate := frameworkaccess.NewGate(t.Context())
		gate.Define("access.users.view", func(context.Context, map[string]any) contractsaccess.Response {
			if tc.allowed {
				return frameworkaccess.NewAllowResponse()
			}
			return frameworkaccess.NewDenyResponse("Permission is required.")
		})
		app.Instance(binding.Gate, gate)
		modules := bindSearch(t, app)
		provider, _ := search.Providers.Get(modules, UsersSearchName)
		hits, err := provider.Search(ctx, search.Query{Text: "account", Limit: 5})
		if err != nil || len(hits) != 1 || hits[0].Label != tc.name || directory.searches != 1 {
			t.Fatalf("search used another application: %+v, %v", hits, err)
		}
		registry, err := subjects.Of(app)
		if err != nil {
			t.Fatal(err)
		}
		summaries, err := registry.Describe(ctx, hits[0].Subject)
		if err != nil || (len(summaries) == 1) != tc.allowed || (directory.gets == 1) != tc.allowed {
			t.Fatalf("subject used another application's Gate: %+v, %v", summaries, err)
		}
		if tc.allowed && summaries[0].Label != tc.name {
			t.Fatalf("subject used another application's directory: %+v", summaries)
		}
	}
	if foreignDirectory.searches != 0 || foreignDirectory.gets != 0 {
		t.Fatal("a callback used the process application's account directory")
	}
}
