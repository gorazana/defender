package providers

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/goravel/framework/contracts/binding"
	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	goravelgorm "github.com/goravel/framework/database/gorm"
	goravelschema "github.com/goravel/framework/database/schema"
	"github.com/goravel/framework/foundation"
	foundationjson "github.com/goravel/framework/foundation/json"
	"github.com/goravel/sqlite"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/gorazana/core/contracts/tenancy"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/database/migrations"
)

type pruningSuccessORM struct {
	contractsorm.Orm
	db  *gormio.DB
	ctx context.Context
}

func (pruningSuccessORM) DatabaseName() string { return "main" }

func (o pruningSuccessORM) WithContext(ctx context.Context) contractsorm.Orm {
	o.ctx = ctx
	return o
}

func (pruningSuccessORM) Config() contractsdatabase.Config {
	return contractsdatabase.Config{Driver: "sqlite"}
}

func (o pruningSuccessORM) Query() contractsorm.Query {
	return goravelgorm.NewQuery(o.ctx, nil, o.Config(), o.db, sqlite.NewGrammar(nil, ""), nil, nil, nil, nil)
}

func (o pruningSuccessORM) Transaction(run func(contractsorm.Query) error) error {
	tx, err := o.Query().BeginTransaction()
	if err != nil {
		return err
	}
	if err := run(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

type pruningNoTenants struct {
	tenancy.Tenants
	calls int
}

func (p *pruningNoTenants) After(context.Context, scope.TenantID, int) ([]scope.TenantID, error) {
	p.calls++
	return nil, nil
}

func TestSessionPruneRegisteredHandlerReturnsNilAfterDatabaseSuccess(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pruning.sqlite")
	db, err := gormio.Open(sqlite.Open(file), &gormio.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	raw.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = raw.Close() })
	app, r := pruningApp(t, 120)
	orm := pruningSuccessORM{db: db, ctx: t.Context()}
	cfg := app.MakeConfig()
	cfg.Add("database.connections.pruning", map[string]any{"driver": "sqlite", "database": file})
	schema, err := goravelschema.NewSchema(cfg, nil, orm, sqlite.NewSqlite(cfg, nil, "pruning"), nil)
	if err != nil {
		t.Fatal(err)
	}
	app.Instance(binding.Schema, schema)
	app.Instance(binding.Orm, orm)
	app.SetJson(foundationjson.New())
	previous := foundation.App
	previousSQLite := sqlite.App
	foundation.App = app
	(&sqlite.ServiceProvider{}).Register(app)
	t.Cleanup(func() {
		foundation.App = previous
		sqlite.App = previousSQLite
	})
	// The pinned Goravel SQLite dialector does not provide GORM's Migrator.
	// Build the real session table through the package's Goravel migration.
	if err := (&migrations.CreateAccountSessions{}).Up(); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, row := range []struct {
		id    string
		seen  time.Duration
		ended time.Duration
	}{
		{"active", 5 * time.Minute, 0},
		{"idle", 3 * time.Hour, 0},
		{"ended-recent", 10 * 24 * time.Hour, 10 * 24 * time.Hour},
		{"ended-old", 91 * 24 * time.Hour, 91 * 24 * time.Hour},
	} {
		var ended, reason any
		if row.ended != 0 {
			ended, reason = now.Add(-row.ended).UnixMilli(), "signed_out"
		}
		if err := db.Exec("INSERT INTO account_sessions(id,user_id,device,address,created_at,last_seen_at,ended_at,ended_reason) VALUES(?,?,?,?,?,?,?,?)", row.id, 11, "", "", now.Add(-row.seen).UnixMilli(), now.Add(-row.seen).UnixMilli(), ended, reason).Error; err != nil {
			t.Fatal(err)
		}
	}
	operations := &pruningNoTenants{}
	app.Instance(tenancy.TenantsBinding, operations)
	handle := pruneHandler(t, r)
	for range 2 {
		if err := handle(t.Context(), struct{}{}); err != nil {
			t.Fatalf("successful registered handler returned an error: %v (%T)", err, err)
		}
		var got []string
		if err := db.Raw("SELECT id || ':' || COALESCE(ended_reason,'open') FROM account_sessions ORDER BY id").Scan(&got).Error; err != nil {
			t.Fatal(err)
		}
		if want := []string{"active:open", "ended-recent:signed_out", "idle:expired"}; !slices.Equal(got, want) {
			t.Fatalf("successful pruning changed the wrong rows: %v", got)
		}
	}
	if operations.calls != 2 {
		t.Fatalf("successful handler skipped tenant enumeration: %d calls", operations.calls)
	}
}
