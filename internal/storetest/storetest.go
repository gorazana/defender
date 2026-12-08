// Package storetest opens Defender's installation and member tables on one
// SQLite file and installs a test application whose ORM and tenant
// databases open it, so Defender's stores, the security ports and their core
// contract suites run against real SQL without booting the application.
//
// Test support only: Defender's non-test code never imports it.
package storetest

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	goravelgorm "github.com/goravel/framework/database/gorm"
	"github.com/goravel/framework/foundation"
	configmock "github.com/goravel/framework/mocks/config"
	foundationmock "github.com/goravel/framework/mocks/foundation"
	"github.com/goravel/sqlite"
	"github.com/stretchr/testify/mock"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/gorazana/core/contracts/tenancy"
	tenancyfake "github.com/gorazana/core/contracts/tenancy/fake"
)

// Store is one test database.
type Store struct {
	DB     *gormio.DB
	writes atomic.Int64
	fail   atomic.Bool
}

// Exec runs a fixture statement directly.
func (s *Store) Exec(t testing.TB, statement string, args ...any) {
	t.Helper()
	if err := s.DB.Exec(statement, args...).Error; err != nil {
		t.Fatal(err)
	}
}

// Writes counts the statements that changed data so far.
func (s *Store) Writes() int { return int(s.writes.Load()) }

// Fail makes every later statement fail, as an unreachable store does.
func (s *Store) Fail() { s.fail.Store(true) }

// ErrDown is the failure of a store after Fail.
var ErrDown = errors.New("storetest: the store is down")

// Schema is every table Defender's stores read and write, installation and
// member, with the columns of its migrations.
var Schema = []string{
	`CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,email TEXT UNIQUE,password TEXT,status TEXT DEFAULT 'active',last_sign_in_at TIMESTAMP,email_verified_at TIMESTAMP,password_changed_at TIMESTAMP,password_change_required BOOLEAN DEFAULT 0,mfa_secret TEXT,mfa_enabled_at TIMESTAMP,mfa_last_step INTEGER DEFAULT 0,avatar_version TEXT DEFAULT '',created_by INTEGER,created_at TIMESTAMP,updated_by INTEGER,updated_at TIMESTAMP)`,
	`CREATE TABLE roles(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE,display_name TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP)`,
	`CREATE TABLE permissions(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT UNIQUE,module TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP)`,
	`CREATE TABLE role_user(role_id INTEGER,user_id INTEGER,PRIMARY KEY(role_id,user_id))`,
	`CREATE TABLE permission_role(permission_id INTEGER,role_id INTEGER,PRIMARY KEY(permission_id,role_id))`,
	`CREATE TABLE permission_user(permission_id INTEGER,user_id INTEGER,PRIMARY KEY(permission_id,user_id))`,
	`CREATE TABLE account_sessions(id TEXT PRIMARY KEY,user_id INTEGER,device TEXT,address TEXT,created_at INTEGER,last_seen_at INTEGER,ended_at INTEGER,ended_reason TEXT)`,
	`CREATE TABLE account_tokens(id TEXT PRIMARY KEY,user_id INTEGER,purpose TEXT,email TEXT,token_hash TEXT UNIQUE,expires_at INTEGER,used_at INTEGER,created_at INTEGER)`,
	`CREATE TABLE account_avatars(user_id INTEGER PRIMARY KEY,version TEXT,media_type TEXT,content_base64 TEXT)`,
	`CREATE TABLE member_sso_policy(tenant_id INTEGER PRIMARY KEY,required BOOLEAN NOT NULL DEFAULT false,break_glass_user_id INTEGER NOT NULL DEFAULT 0,revision INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE member_external_identities(tenant_id INTEGER,provider_id TEXT,subject TEXT,provider_label TEXT,user_id INTEGER,created_at TEXT,PRIMARY KEY(tenant_id,provider_id,subject))`,
	`CREATE TABLE member_users(tenant_id INTEGER,id INTEGER,name TEXT,email TEXT,password TEXT,created_at TIMESTAMP,created_by INTEGER,updated_at TIMESTAMP,updated_by INTEGER,status TEXT DEFAULT 'active',last_sign_in_at TIMESTAMP,email_verified_at TIMESTAMP,password_changed_at TIMESTAMP,mfa_secret TEXT,mfa_enabled_at TIMESTAMP,mfa_last_step INTEGER DEFAULT 0,password_change_required BOOLEAN DEFAULT 0,avatar_version TEXT DEFAULT '',PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,email))`,
	`CREATE TABLE member_account_sessions(tenant_id INTEGER,id TEXT,user_id INTEGER,device TEXT,address TEXT,created_at INTEGER,last_seen_at INTEGER,ended_at INTEGER,ended_reason TEXT,PRIMARY KEY(tenant_id,id))`,
	`CREATE TABLE member_account_avatars(tenant_id INTEGER,user_id INTEGER,version TEXT,media_type TEXT,content_base64 TEXT,PRIMARY KEY(tenant_id,user_id))`,
	`CREATE TABLE access_person_accounts(tenant_id INTEGER,person_id TEXT,user_id INTEGER,email TEXT,name TEXT,locale TEXT,role_keys TEXT,created_by INTEGER,created_at DATETIME,PRIMARY KEY(tenant_id,person_id))`,
	`CREATE TABLE member_account_tokens(tenant_id INTEGER,id TEXT,user_id INTEGER,purpose TEXT,email TEXT,token_hash TEXT,expires_at INTEGER,used_at INTEGER,created_at INTEGER,PRIMARY KEY(tenant_id,id))`,
	`CREATE TABLE member_roles(tenant_id INTEGER,id INTEGER,name TEXT,display_name TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,name))`,
	`CREATE TABLE member_permissions(tenant_id INTEGER,id INTEGER,name TEXT,module TEXT,description TEXT,created_at TIMESTAMP,updated_at TIMESTAMP,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,name))`,
	`CREATE TABLE member_role_user(tenant_id INTEGER,role_id INTEGER,user_id INTEGER,PRIMARY KEY(tenant_id,role_id,user_id))`,
	`CREATE TABLE member_permission_role(tenant_id INTEGER,permission_id INTEGER,role_id INTEGER,PRIMARY KEY(tenant_id,permission_id,role_id))`,
	`CREATE TABLE member_permission_user(tenant_id INTEGER,permission_id INTEGER,user_id INTEGER,PRIMARY KEY(tenant_id,permission_id,user_id))`,
}

// Env is a key of Open's bound map whose string value the config answers for
// app.env (absent: "", which counts as production).
const Env = "storetest:app.env"

// Open creates the schema on a new SQLite file and installs, for the rest of
// the test, an application whose ORM and every tenant database open it and
// whose config answers app.key and app.name. Bindings named in bound are
// resolved to their values; every other Make fails as an unbound key.
func Open(t *testing.T, bound map[string]any) *Store {
	t.Helper()
	db, err := gormio.Open(sqlite.Open(filepath.Join(t.TempDir(), "store.sqlite")), &gormio.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	raw.SetMaxOpenConns(1)
	s := &Store{DB: db}
	for _, statement := range Schema {
		s.Exec(t, statement)
	}
	count := func(tx *gormio.DB) {
		if tx.Error == nil && tx.Statement.RowsAffected > 0 {
			s.writes.Add(1)
		}
	}
	down := func(tx *gormio.DB) {
		if s.fail.Load() {
			_ = tx.AddError(ErrDown)
		}
	}
	_ = db.Callback().Create().After("gorm:create").Register("storetest:writes", count)
	_ = db.Callback().Update().After("gorm:update").Register("storetest:writes", count)
	_ = db.Callback().Delete().After("gorm:delete").Register("storetest:writes", count)
	_ = db.Callback().Raw().After("gorm:raw").Register("storetest:writes", count)
	_ = db.Callback().Query().Before("gorm:query").Register("storetest:down", down)
	_ = db.Callback().Create().Before("gorm:create").Register("storetest:down", down)
	_ = db.Callback().Update().Before("gorm:update").Register("storetest:down", down)
	_ = db.Callback().Delete().Before("gorm:delete").Register("storetest:down", down)
	_ = db.Callback().Raw().Before("gorm:raw").Register("storetest:down", down)
	_ = db.Callback().Row().Before("gorm:row").Register("storetest:down", down)

	Install(t, db, bound)
	return s
}

// Connection is the database connection every tenant's store is on.
const Connection = "shared"

// Install installs, for the rest of the test, an application whose ORM
// opens db, whose tenancy.stores places every tenant on db (connection
// Connection, registered in database.connections) and whose config answers
// app.key and app.name. Bindings named in bound are resolved to their
// values; every other Make fails as an unbound key.
func Install(t *testing.T, db *gormio.DB, bound map[string]any) {
	t.Helper()
	config := configmock.NewConfig(t)
	if env, ok := bound[Env].(string); ok {
		config.EXPECT().GetString("app.env").Return(env).Maybe()
		delete(bound, Env)
	}
	config.EXPECT().GetString("app.key").Return("storetest-application-key-0123456789").Maybe()
	config.EXPECT().GetString("app.name").Return("Storetest").Maybe()
	config.EXPECT().GetString("app.url").Return("http://installation.test").Maybe()
	config.EXPECT().GetString(mock.Anything).Return("").Maybe()
	config.EXPECT().GetBool(mock.Anything).Return(false).Maybe()
	config.EXPECT().GetInt(mock.Anything).Return(0).Maybe()
	config.EXPECT().GetInt(mock.Anything, mock.Anything).Return(0).Maybe()
	config.EXPECT().Get("database.connections." + Connection).Return(map[string]any{"driver": "sqlite"}).Maybe()
	config.EXPECT().Get(mock.Anything).Return(nil).Maybe()
	app := foundationmock.NewApplication(t)
	app.EXPECT().MakeOrm().Return(orm{db: db}).Maybe()
	app.EXPECT().MakeConfig().Return(config).Maybe()
	if _, ok := bound[tenancy.StoresBinding]; !ok {
		app.EXPECT().Make(tenancy.StoresBinding).Return(tenancyfake.NewStores(tenancy.Store{Connection: Connection}), nil).Maybe()
	}
	for key, value := range bound {
		app.EXPECT().Make(key).Return(value, nil).Maybe()
	}
	app.EXPECT().Make(mock.Anything).Return(nil, errors.New("storetest: binding not found")).Maybe()
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
}

// grammar is SQLite's grammar without the application JSON service.
type grammar struct{ *sqlite.Grammar }

func (grammar) CompileJsonColumnsUpdate(values map[string]any) (map[string]any, error) {
	return values, nil
}

// orm is Goravel's ORM on the test file.
type orm struct {
	contractsorm.Orm
	db  *gormio.DB
	ctx context.Context
}

func (o orm) WithContext(ctx context.Context) contractsorm.Orm { o.ctx = ctx; return o }
func (o orm) Connection(string) contractsorm.Orm               { return o }
func (o orm) Config() contractsdatabase.Config {
	return contractsdatabase.Config{Driver: "sqlite"}
}

func (o orm) Query() contractsorm.Query {
	ctx := o.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return goravelgorm.NewQuery(ctx, nil, o.Config(), o.db, grammar{sqlite.NewGrammar(nil, "")}, nil, nil, nil, nil)
}

func (o orm) Transaction(fn func(contractsorm.Query) error) error {
	tx, err := o.Query().BeginTransaction()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
