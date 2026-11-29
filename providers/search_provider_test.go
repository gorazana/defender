package providers

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	contractsfoundation "github.com/goravel/framework/contracts/foundation"
	goravelgorm "github.com/goravel/framework/database/gorm"
	"github.com/goravel/framework/foundation"
	"github.com/goravel/sqlite"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"

	corecontracts "github.com/gorazana/core/contracts"
	coredomain "github.com/gorazana/core/domain"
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
	scope, _ := corecontracts.TenantScopeFrom(ctx)
	return corecontracts.TenantDatabase{Driver: "sqlite", TenantID: scope.TenantID, Connection: scope.Connection}, nil
}

type searchPlatformDirectory struct {
	contracts.UserDirectory
	user domain.User
}

func (d *searchPlatformDirectory) Search(context.Context, contracts.UserQuery) (contracts.UserPage, error) {
	return contracts.UserPage{Users: []domain.User{d.user}, Total: 1}, nil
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
		return nil, errors.New("unexpected search fixture binding")
	}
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
	app := &searchRoleApp{orm: searchRoleORM{db: db}, translator: translations, platform: &searchPlatformDirectory{}}
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
	provider := usersSearch()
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
			actor := corecontracts.SearchActor{UserID: 11, Realm: corecontracts.SearchPlatform}
			if !tc.platform {
				ctx = corecontracts.WithTenantScope(ctx, corecontracts.TenantScope{TenantID: 7, Connection: "synthetic"})
				actor.Realm = corecontracts.SearchTenant
			}
			exec(`UPDATE member_roles SET name=?,display_name=? WHERE tenant_id=7 AND id=9`, tc.role, tc.stored)
			app.platform.user = domain.User{Base: coredomain.Base{ID: 11}, Name: "Synthetic account", Email: "reader@example.test", Status: domain.StatusActive, Roles: []domain.Role{{Name: tc.role, DisplayName: tc.stored}}}
			var before entities.MemberRole
			if err := db.Table("member_roles").Where("tenant_id=7 AND id=9").Take(&before).Error; err != nil {
				t.Fatal(err)
			}
			hits, err := provider.Search(ctx, actor, corecontracts.SearchQuery{Text: "reader", Limit: 5})
			if err != nil || hits.Total != 1 || len(hits.Results) != 1 {
				t.Fatalf("search hits = %+v, %v", hits, err)
			}
			result := hits.Results[0]
			if result.ID != "11" || result.Title != "Synthetic account" || result.Snippet != "reader@example.test" || result.URL != "/admin/users/11" {
				t.Fatalf("search identity changed: %+v", result)
			}
			wantFields := []corecontracts.SearchField{{Label: "access.email", Value: "reader@example.test"}, {Label: "access.status", Value: "access.status_active", Translate: true}, {Label: "access.roles", Value: tc.want}}
			if !reflect.DeepEqual(result.Fields, wantFields) {
				t.Errorf("preview fields = %+v; want %+v", result.Fields, wantFields)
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
