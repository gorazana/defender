package documents

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	contractsconfig "github.com/goravel/framework/contracts/config"
	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	contractsfoundation "github.com/goravel/framework/contracts/foundation"
	goravelgorm "github.com/goravel/framework/database/gorm"
	"github.com/goravel/framework/foundation"
	"github.com/goravel/sqlite"
	_ "github.com/ncruces/go-sqlite3/embed"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/contracts/tenancy"
	tenancyfake "github.com/gorazana/core/contracts/tenancy/fake"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
)

type importReviewLabelKey struct{}
type importReviewTranslator struct{}

func (importReviewTranslator) Lookup(ctx context.Context, key string, _ map[string]any) (string, bool) {
	label, ok := ctx.Value(importReviewLabelKey{}).(string)
	return label, ok && key == "access.role.owner.name"
}
func (t importReviewTranslator) Text(ctx context.Context, key string, params map[string]any) string {
	if label, ok := t.Lookup(ctx, key, params); ok {
		return label
	}
	return key
}
func (importReviewTranslator) Messages(context.Context, ...string) map[string]string { return nil }

type importReviewORM struct {
	contractsorm.Orm
	db  *gormio.DB
	ctx context.Context
}

func (o importReviewORM) WithContext(ctx context.Context) contractsorm.Orm { o.ctx = ctx; return o }
func (o importReviewORM) Connection(string) contractsorm.Orm               { return o }
func (o importReviewORM) Config() contractsdatabase.Config {
	return contractsdatabase.Config{Driver: "sqlite"}
}
func (o importReviewORM) Query() contractsorm.Query {
	return goravelgorm.NewQuery(o.ctx, nil, o.Config(), o.db, sqlite.NewGrammar(nil, ""), nil, nil, nil, nil)
}

type importReviewApp struct {
	contractsfoundation.Application
	db *gormio.DB
}

func (a importReviewApp) MakeOrm() contractsorm.Orm { return importReviewORM{db: a.db} }
func (a importReviewApp) Make(key any) (any, error) {
	switch key {
	case tenancy.StoresBinding:
		return tenancyfake.NewStores(tenancy.Store{Connection: "import-review"}), nil
	case corecontracts.TranslatorBinding:
		return importReviewTranslator{}, nil
	default:
		return nil, errors.New("unexpected import review service")
	}
}
func (importReviewApp) MakeConfig() contractsconfig.Config { return importReviewConfig{} }

// importReviewConfig registers the store's connection (database.Scoped
// checks it) and answers nothing else.
type importReviewConfig struct{ contractsconfig.Config }

func (importReviewConfig) Get(path string, _ ...any) any {
	if path == "database.connections.import-review" {
		return map[string]any{"driver": "sqlite"}
	}
	return nil
}
func (importReviewConfig) GetString(string, ...string) string { return "" }

type importReviewChecker struct{}

func (importReviewChecker) Allows(context.Context, uint, string) (bool, error) { return true, nil }

// Exercise import planning through the real scoped repositories, without
// booting an application or touching any database outside this test directory.
func importReviewFixture(t *testing.T, grantOwner bool) (*Accounts, *gormio.DB, context.Context) {
	t.Helper()
	db, err := gormio.Open(sqlite.Open(filepath.Join(t.TempDir(), "import-review.sqlite")), &gormio.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	for _, statement := range []string{
		`CREATE TABLE member_users(tenant_id INTEGER,id INTEGER,name TEXT,email TEXT,password TEXT,created_at TIMESTAMP,created_by INTEGER,updated_at TIMESTAMP,updated_by INTEGER,status TEXT DEFAULT 'active',last_sign_in_at TIMESTAMP,email_verified_at TIMESTAMP,password_changed_at TIMESTAMP,mfa_enabled_at TIMESTAMP,password_change_required BOOLEAN DEFAULT 0,avatar_version TEXT DEFAULT '',PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_roles(tenant_id INTEGER,id INTEGER,name TEXT,display_name TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_permissions(tenant_id INTEGER,id INTEGER,name TEXT,module TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id))`,
		`CREATE TABLE member_role_user(tenant_id INTEGER,role_id INTEGER,user_id INTEGER,PRIMARY KEY(tenant_id,role_id,user_id))`,
		`CREATE TABLE member_permission_role(tenant_id INTEGER,permission_id INTEGER,role_id INTEGER,PRIMARY KEY(tenant_id,permission_id,role_id))`,
		`CREATE TABLE member_permission_user(tenant_id INTEGER,permission_id INTEGER,user_id INTEGER,PRIMARY KEY(tenant_id,permission_id,user_id))`,
	} {
		if err := db.Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	owner := coredatabase.Owned{TenantID: 1}
	fixtures := []any{
		&entities.MemberUser{Owned: owner, ID: 1, Name: "Import operator", Email: "operator@example.test", Status: "active"},
		&entities.MemberRole{Owned: owner, ID: 7, Name: "owner", DisplayName: "Tenant owner"},
		&entities.MemberPermission{Owned: owner, ID: 3, Name: "access.users.view", Module: "access"},
		&entities.MemberPermissionRole{Owned: owner, PermissionID: 3, RoleID: 7},
	}
	if grantOwner {
		fixtures = append(fixtures, &entities.MemberPermissionUser{Owned: owner, PermissionID: 3, UserID: 1})
	}
	for _, fixture := range fixtures {
		if err := db.Create(fixture).Error; err != nil {
			t.Fatal(err)
		}
	}
	previous := foundation.App
	foundation.App = importReviewApp{db: db}
	t.Cleanup(func() { foundation.App = previous })
	accounts := &Accounts{Checker: func() (contracts.AccountPermissions, error) { return importReviewChecker{}, nil }}
	ctx := scope.WithTenant(context.Background(), 1)
	return accounts, db, ctx
}

func importReviewRow(role string) []corecontracts.ImportRow {
	return []corecontracts.ImportRow{{Line: 2, Values: map[string]string{"email": "new@example.test", "full_name": "New person", "roles": role}}}
}

func TestAccountImportReviewLabelsKeepStoredLookupKeysAndCustomText(t *testing.T) {
	accounts, db, base := importReviewFixture(t, true)
	for _, tc := range []struct{ test, name, stored, input, label, want string }{
		{"machine_name", "owner", "Tenant owner", "owner", "School owner", "School owner"},
		{"stored_title", "owner", "Tenant owner", "Tenant owner", "School owner", "School owner"},
		{"french", "owner", "Tenant owner", "owner", "Responsable de votre École", "Responsable de votre École"},
		{"custom_title", "owner", "  Our tenant role  ", "owner", "School owner", "  Our tenant role  "},
		{"empty_title", "owner", "", "owner", "School owner", "owner"},
		{"unrelated_role", "custom", "Tenant owner", "custom", "School owner", "Tenant owner"},
	} {
		t.Run(tc.test, func(t *testing.T) {
			if err := db.Model(&entities.MemberRole{}).Where("tenant_id = ? AND id = ?", 1, 7).Updates(map[string]any{"name": tc.name, "display_name": tc.stored}).Error; err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(base, importReviewLabelKey{}, tc.label)
			result, err := accounts.build(ctx, corecontracts.DataActor{UserID: 1}, importReviewRow(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			if len(result.plan.Issues) != 0 || len(result.plan.Rows) != 1 || result.plan.Rows[0].Action != corecontracts.ImportCreate {
				t.Fatalf("stored role lookup was not accepted: %#v", result.plan)
			}
			want := []string{"new account (invited by email)", "+ " + tc.want}
			if !reflect.DeepEqual(result.plan.Rows[0].Changes, want) {
				t.Errorf("review changes = %#v; want %#v", result.plan.Rows[0].Changes, want)
			}
			if !reflect.DeepEqual(result.accounts[2].AddRoleIDs, []uint{7}) {
				t.Errorf("planned role IDs changed: %#v", result.accounts[2].AddRoleIDs)
			}
			var stored entities.MemberRole
			if err := db.Where("tenant_id = ? AND id = ?", 1, 7).First(&stored).Error; err != nil || stored.Name != tc.name || stored.DisplayName != tc.stored {
				t.Fatalf("planning changed the stored role: %#v, %v", stored, err)
			}
		})
	}
}

func TestAccountImportReviewDenialUsesConfiguredRoleLabel(t *testing.T) {
	accounts, _, base := importReviewFixture(t, false)
	for _, label := range []string{"School owner", "Responsable de votre École"} {
		for _, input := range []string{"owner", "Tenant owner"} {
			ctx := context.WithValue(base, importReviewLabelKey{}, label)
			plan, err := accounts.Target().Plan(ctx, corecontracts.DataActor{UserID: 1}, importReviewRow(input))
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.Rows) != 1 || plan.Rows[0].Action != corecontracts.ImportReject || len(plan.Issues) != 1 || plan.Issues[0].Code != "not_permitted" {
				t.Fatalf("role authority or stored lookup changed: %#v", plan)
			}
			if got, want := plan.Issues[0].Message, "You cannot grant the role "+label; got != want {
				t.Errorf("review denial for %q = %q; want %q", input, got, want)
			}
		}
	}
}
