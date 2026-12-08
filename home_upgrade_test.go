package defender_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goravel/framework/contracts/binding"
	"github.com/goravel/framework/contracts/database"
	goravelgorm "github.com/goravel/framework/database/gorm"
	frameworkorm "github.com/goravel/framework/database/orm"
	frameworkfoundation "github.com/goravel/framework/foundation"
	"github.com/goravel/sqlite"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
	"github.com/gorazana/core/testing/fakes"
	"github.com/gorazana/defender"
	gormio "gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Use Goravel v1.18.0's real ORM, query and transaction, backed by a
// disposable SQLite file. Bind that ORM to the test application exactly
// as the public module upgrade hook will resolve it.
func homeUpgradeStore(t *testing.T, prefix string, coreOwner string) (*sql.DB, module.Upgrader) {
	t.Helper()
	filename := filepath.Join(t.TempDir(), "home.sqlite")
	db, err := gormio.Open(sqlite.Open(filename), &gormio.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	pool.SetMaxOpenConns(1)
	cfg := database.Config{Driver: "SQLite", Connection: "sqlite", Database: filename, Prefix: prefix}
	q := goravelgorm.NewQuery(context.Background(), nil, cfg, db, homeGrammar{sqlite.NewGrammar(nil, prefix)}, nil, nil, nil, nil)
	o := frameworkorm.NewOrm(context.Background(), nil, cfg.Connection, cfg, q, nil, nil, nil, nil, nil)
	app := fakes.App(t)
	app.Instance(binding.Orm, o)
	// fakes.App's tenancy.stores places every tenant on "default", without
	// a prefix; database.Scoped checks the connection is registered.
	app.MakeConfig().Add("database.connections.default", map[string]any{"driver": "sqlite", "database": filename})
	previous := frameworkfoundation.App
	frameworkfoundation.App = app
	t.Cleanup(func() { frameworkfoundation.App = previous })

	homeExec(t, pool, "PRAGMA foreign_keys=ON")
	for _, stmt := range []string{
		"CREATE TABLE P_users (id INTEGER PRIMARY KEY)",
		"CREATE TABLE P_roles (id INTEGER PRIMARY KEY)",
		"CREATE TABLE P_permissions (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, module TEXT NOT NULL)",
		"CREATE TABLE P_role_user (role_id INTEGER REFERENCES P_roles(id), user_id INTEGER REFERENCES P_users(id), PRIMARY KEY(role_id,user_id))",
		"CREATE TABLE P_permission_role (permission_id INTEGER REFERENCES P_permissions(id), role_id INTEGER REFERENCES P_roles(id), PRIMARY KEY(permission_id,role_id))",
		"CREATE TABLE P_permission_user (permission_id INTEGER REFERENCES P_permissions(id), user_id INTEGER REFERENCES P_users(id), PRIMARY KEY(permission_id,user_id))",
		"INSERT INTO P_users VALUES (1),(2),(3),(4),(5)",
		"INSERT INTO P_roles VALUES (1),(2),(3)",
		"INSERT INTO P_role_user VALUES (1,1),(3,3)",
		"INSERT INTO P_permissions VALUES (10,'access.dashboard.view','access'),(30,'access.users.view','access')",
		"INSERT INTO P_permission_role VALUES (10,1),(10,2),(30,3)",
		"INSERT INTO P_permission_user VALUES (10,2),(10,4),(30,3)",
		// Tenant grants are not part of this installation migration.
		"CREATE TABLE P_member_permission_role (tenant_id INTEGER, permission_id INTEGER, role_id INTEGER)",
		"CREATE TABLE P_member_permission_user (tenant_id INTEGER, permission_id INTEGER, user_id INTEGER)",
		"INSERT INTO P_member_permission_role VALUES (7,10,1)",
		"INSERT INTO P_member_permission_user VALUES (7,10,2)",
	} {
		homeExec(t, pool, strings.ReplaceAll(stmt, "P_", prefix))
	}
	if coreOwner != "" {
		homeExec(t, pool, "INSERT INTO "+prefix+"permissions VALUES (20,'core.home.view',?)", coreOwner)
		// An existing destination assignment is preserved rather than
		// duplicated. New-key-only assignments are preserved as well.
		homeExec(t, pool, "INSERT INTO "+prefix+"permission_role VALUES (20,2)")
		homeExec(t, pool, "INSERT INTO "+prefix+"permission_user VALUES (20,4),(20,5)")
	}
	descriptor := defender.Module()
	if _, ok := descriptor.(module.Installer); ok {
		t.Fatal("fresh install must not invoke the grant copy")
	}
	upgrade, ok := descriptor.(module.Upgrader)
	if !ok {
		t.Fatal("Defender module does not expose the upgrade hook")
	}
	return pool, upgrade
}

func homeExec(t *testing.T, db *sql.DB, sql string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func homeRows(t *testing.T, db *sql.DB, sql string) [][]string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), sql)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var values [][]string
	for rows.Next() {
		v := make([]string, len(cols))
		args := make([]any, len(cols))
		for i := range v {
			args[i] = &v[i]
		}
		if err := rows.Scan(args...); err != nil {
			t.Fatal(err)
		}
		values = append(values, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return values
}

func homeSnapshot(t *testing.T, db *sql.DB, prefix string) map[string][][]string {
	t.Helper()
	snapshot := map[string][][]string{}
	for _, table := range []string{"users", "roles", "permissions", "role_user", "permission_role", "permission_user", "member_permission_role", "member_permission_user"} {
		snapshot[table] = homeRows(t, db, "SELECT * FROM "+prefix+table+" ORDER BY 1"+func() string {
			if table == "users" || table == "roles" || table == "permissions" {
				return ""
			}
			return ",2"
		}())
	}
	return snapshot
}

func TestUpgradeCarriesHomeGrantsWithoutCreatingRights(t *testing.T) {
	for _, prefix := range []string{"", "app_"} {
		t.Run("prefix="+prefix, func(t *testing.T) {
			db, upgrader := homeUpgradeStore(t, prefix, "core")
			before := homeSnapshot(t, db, prefix)
			old, next := module.Version{Minor: 4}, module.Version{Minor: 5}
			if err := upgrader.Upgrade(t.Context(), old, next); err != nil {
				t.Fatal(err)
			}
			after := homeSnapshot(t, db, prefix)
			expected := homeSnapshotCopy(before)
			expected["permission_role"] = [][]string{{"10", "1"}, {"10", "2"}, {"20", "1"}, {"20", "2"}, {"30", "3"}}
			expected["permission_user"] = [][]string{{"10", "2"}, {"10", "4"}, {"20", "2"}, {"20", "4"}, {"20", "5"}, {"30", "3"}}
			if !reflect.DeepEqual(after, expected) {
				t.Fatalf("grants or unrelated rows changed:\ngot  %v\nwant %v", after, expected)
			}
			// Fail if a repeat attempts even an INSERT, not merely if a
			// duplicate happens to survive an ON CONFLICT clause.
			for _, table := range []string{"permission_role", "permission_user"} {
				homeExec(t, db, "CREATE TRIGGER "+prefix+table+"_no_retry BEFORE INSERT ON "+prefix+table+" BEGIN SELECT RAISE(ABORT,'unexpected repeated grant write'); END")
			}
			if err := upgrader.Upgrade(t.Context(), old, next); err != nil {
				t.Fatalf("idempotent retry: %v", err)
			}
			if got := homeSnapshot(t, db, prefix); !reflect.DeepEqual(got, after) {
				t.Fatalf("retry changed state: %v", got)
			}
			// A subsequent release must not restore a grant revoked after
			// the cutover. No copy on later upgrade or before the boundary.
			homeExec(t, db, "DELETE FROM "+prefix+"permission_user WHERE permission_id=20 AND user_id=2")
			revoked := homeSnapshot(t, db, prefix)
			if err := upgrader.Upgrade(t.Context(), next, module.Version{Minor: 6}); err != nil {
				t.Fatal(err)
			}
			if err := upgrader.Upgrade(t.Context(), old, module.Version{Minor: 4, Patch: 1}); err != nil {
				t.Fatal(err)
			}
			if got := homeSnapshot(t, db, prefix); !reflect.DeepEqual(got, revoked) {
				t.Fatalf("out-of-boundary upgrade rewrote state: %v", got)
			}
		})
	}
}

// R34.2: an existing installation without an applied module version is
// upgraded from 0.0.0, not from an inferred source or Core version. A retry
// before the runner records the target must also be harmless.
func TestUpgradeFromUnknownVersionCopiesHomeGrantsOnce(t *testing.T) {
	db, upgrader := homeUpgradeStore(t, "", "core")
	from, to := module.Version{}, module.Version{Minor: 5}
	before := homeSnapshot(t, db, "")
	expected := homeSnapshotCopy(before)
	expected["permission_role"] = [][]string{{"10", "1"}, {"10", "2"}, {"20", "1"}, {"20", "2"}, {"30", "3"}}
	expected["permission_user"] = [][]string{{"10", "2"}, {"10", "4"}, {"20", "2"}, {"20", "4"}, {"20", "5"}, {"30", "3"}}
	if err := upgrader.Upgrade(t.Context(), from, to); err != nil {
		t.Fatalf("upgrade from 0.0.0: %v", err)
	}
	if got := homeSnapshot(t, db, ""); !reflect.DeepEqual(got, expected) {
		t.Fatalf("unknown version grant copy changed unexpected rows: got %v, want %v", got, expected)
	}
	// A successful retry must not even attempt a grant write. A snapshot
	// alone would not detect duplicate INSERT attempts hidden by ON CONFLICT.
	for _, table := range []string{"permission_role", "permission_user"} {
		for _, operation := range []string{"INSERT", "UPDATE", "DELETE"} {
			homeExec(t, db, "CREATE TRIGGER "+table+"_zero_retry_"+operation+
				" BEFORE "+operation+" ON "+table+
				" BEGIN SELECT RAISE(ABORT,'unexpected zero-version retry grant write'); END")
		}
	}
	if err := upgrader.Upgrade(t.Context(), from, to); err != nil {
		t.Fatalf("retry from 0.0.0: %v", err)
	}
	if got := homeSnapshot(t, db, ""); !reflect.DeepEqual(got, expected) {
		t.Fatalf("zero-version retry changed state: %v", got)
	}
}

func homeSnapshotCopy(source map[string][][]string) map[string][][]string {
	result := make(map[string][][]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func TestUpgradeRequiresExistingCoreOwnedHomePermission(t *testing.T) {
	for _, owner := range []string{"", "foreign"} {
		t.Run("owner="+owner, func(t *testing.T) {
			db, upgrader := homeUpgradeStore(t, "", owner)
			before := homeSnapshot(t, db, "")
			err := upgrader.Upgrade(t.Context(), module.Version{Minor: 4}, module.Version{Minor: 5})
			var classified *errs.Error
			if !errors.As(err, &classified) || classified.Kind != errs.Unavailable {
				t.Fatalf("missing core permission: %v", err)
			}
			if got := homeSnapshot(t, db, ""); !reflect.DeepEqual(got, before) {
				t.Fatalf("failed upgrade wrote state: %v", got)
			}
			// Core's seeder can now create/fix its own row; the hook is
			// retryable and neither creates nor claims the row itself.
			if owner == "" {
				homeExec(t, db, "INSERT INTO permissions VALUES (20,'core.home.view','core')")
			} else {
				homeExec(t, db, "UPDATE permissions SET module='core' WHERE id=20")
			}
			if err := upgrader.Upgrade(t.Context(), module.Version{Minor: 4}, module.Version{Minor: 5}); err != nil {
				t.Fatalf("retry after core row: %v", err)
			}
			if got := homeRows(t, db, "SELECT role_id FROM permission_role WHERE permission_id=20 ORDER BY role_id"); !reflect.DeepEqual(got, [][]string{{"1"}, {"2"}}) {
				t.Fatalf("role grants after retry: %v", got)
			}
			if got := homeRows(t, db, "SELECT user_id FROM permission_user WHERE permission_id=20 ORDER BY user_id"); len(got) < 2 || got[0][0] != "2" || got[1][0] != "4" {
				t.Fatalf("user grants after retry: %v", got)
			}
		})
	}
}

func TestUpgradeRollsBackRoleGrantsWhenDirectGrantCopyFails(t *testing.T) {
	db, upgrader := homeUpgradeStore(t, "", "core")
	homeExec(t, db, "CREATE TRIGGER reject_user_copy BEFORE INSERT ON permission_user WHEN NEW.permission_id=20 BEGIN SELECT RAISE(ABORT,'injected direct grant write failure'); END")
	before := homeSnapshot(t, db, "")
	err := upgrader.Upgrade(t.Context(), module.Version{Minor: 4}, module.Version{Minor: 5})
	if err == nil {
		t.Fatal("injected direct grant failure was ignored")
	}
	if got := homeSnapshot(t, db, ""); !reflect.DeepEqual(got, before) {
		t.Fatalf("partial grant copy survived transaction: %v", got)
	}
	homeExec(t, db, "DROP TRIGGER reject_user_copy")
	if err := upgrader.Upgrade(t.Context(), module.Version{Minor: 4}, module.Version{Minor: 5}); err != nil {
		t.Fatalf("retry after failure: %v", err)
	}
	if got := homeRows(t, db, "SELECT role_id FROM permission_role WHERE permission_id=20 ORDER BY role_id"); !reflect.DeepEqual(got, [][]string{{"1"}, {"2"}}) {
		t.Fatalf("role grants after retry: %v", got)
	}
}

func TestUpgradeWithoutOldPermissionDoesNotCreateGrants(t *testing.T) {
	db, upgrader := homeUpgradeStore(t, "", "core")
	homeExec(t, db, "DELETE FROM permission_role WHERE permission_id=10")
	homeExec(t, db, "DELETE FROM permission_user WHERE permission_id=10")
	homeExec(t, db, "DELETE FROM permissions WHERE id=10")
	before := homeSnapshot(t, db, "")
	if err := upgrader.Upgrade(t.Context(), module.Version{Minor: 4}, module.Version{Minor: 5}); err != nil {
		t.Fatal(err)
	}
	if got := homeSnapshot(t, db, ""); !reflect.DeepEqual(got, before) {
		t.Fatalf("created grants without old permission: %v", got)
	}
}

// homeGrammar is SQLite's grammar without the application JSON service (no
// JSON column is updated here).
type homeGrammar struct{ *sqlite.Grammar }

func (homeGrammar) CompileJsonColumnsUpdate(values map[string]any) (map[string]any, error) {
	return values, nil
}
