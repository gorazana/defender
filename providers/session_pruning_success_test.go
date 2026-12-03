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
	"github.com/goravel/framework/foundation"
	"github.com/goravel/sqlite"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/entities"
)

type pruningSuccessORM struct {
	contractsorm.Orm
	db  *gormio.DB
	ctx context.Context
}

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

type pruningNoTenants struct {
	corecontracts.TenantOperations
	calls int
}

func (p *pruningNoTenants) Tenants(context.Context) ([]uint, error) {
	p.calls++
	return nil, nil
}

func TestSessionPruneRegisteredHandlerReturnsNilAfterDatabaseSuccess(t *testing.T) {
	db, err := gormio.Open(sqlite.Open(filepath.Join(t.TempDir(), "pruning.sqlite")), &gormio.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	raw.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = raw.Close() })
	if err := db.AutoMigrate(&entities.AccountSession{}); err != nil {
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
		if err := db.Exec("INSERT INTO account_sessions(id,user_id,last_seen_at,ended_at,ended_reason) VALUES(?,?,?,?,?)", row.id, 11, now.Add(-row.seen).UnixMilli(), ended, reason).Error; err != nil {
			t.Fatal(err)
		}
	}
	app, r := pruningApp(t, 120)
	operations := &pruningNoTenants{}
	app.Instance(corecontracts.TenantOperationsBinding, operations)
	app.Instance(binding.Orm, pruningSuccessORM{db: db})
	previous := foundation.App
	foundation.App = app
	t.Cleanup(func() { foundation.App = previous })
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
