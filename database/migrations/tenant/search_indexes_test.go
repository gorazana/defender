package tenant

import (
	"context"
	"testing"

	"github.com/goravel/framework/contracts/database"
	mocksorm "github.com/goravel/framework/mocks/database/orm"
	mocksschema "github.com/goravel/framework/mocks/database/schema"
)

// PERF-F15e: the tenant search index migration is PostgreSQL-only. On SQLite
// its Up only asks the driver (the mock fails the test on any Sql call).
func TestAddMemberSearchIndexesIsANoOpOnSQLite(t *testing.T) {
	migration := AddMemberSearchIndexes()
	if migration.Signature == "" || len(migration.Tables) != 0 {
		t.Fatalf("migration %+v must be index-only", migration)
	}
	for round := 0; round < 2; round++ {
		orm := mocksorm.NewOrm(t)
		orm.EXPECT().Config().Return(database.Config{Driver: "SQLite"})
		s := mocksschema.NewSchema(t)
		s.EXPECT().Orm().Return(orm)
		if err := migration.Up(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	// The definitions must match the LOWER(...) arguments of
	// repositories/member_users.go Search exactly.
	want := []string{"USING gin ((lower(name)) gin_trgm_ops)", "USING gin ((lower(email)) gin_trgm_ops)"}
	indexes := AddMemberSearchIndexesIndexes()
	if len(indexes) != len(want) {
		t.Fatalf("indexes %+v", indexes)
	}
	for i, index := range indexes {
		if len(index.Name) > 63 || index.Table != "member_users" || index.Definition != want[i] || !index.Trigram {
			t.Errorf("index %+v", index)
		}
	}
}
