package migrations

import (
	"testing"

	"github.com/goravel/framework/contracts/database"
	mocksorm "github.com/goravel/framework/mocks/database/orm"
	mocksschema "github.com/goravel/framework/mocks/database/schema"
)

// PERF-F15e: the landlord search index migration is PostgreSQL-only. On
// SQLite it only asks the driver (the mock fails the test on any Sql call).
func TestAddSearchIndexesIsANoOpOnSQLite(t *testing.T) {
	if (&AddSearchIndexes{}).Signature() == "" {
		t.Fatal("empty signature")
	}
	for round := 0; round < 2; round++ {
		orm := mocksorm.NewOrm(t)
		orm.EXPECT().Config().Return(database.Config{Driver: "SQLite"})
		s := mocksschema.NewSchema(t)
		s.EXPECT().Orm().Return(orm)
		if err := addSearchIndexes(s); err != nil {
			t.Fatal(err)
		}
	}
	// The definitions must match the LOWER(...) arguments of
	// repositories/user_directory.go Search exactly.
	want := []string{"USING gin ((lower(name)) gin_trgm_ops)", "USING gin ((lower(email)) gin_trgm_ops)"}
	indexes := SearchIndexes()
	if len(indexes) != len(want) {
		t.Fatalf("indexes %+v", indexes)
	}
	for i, index := range indexes {
		if len(index.Name) > 63 || index.Table != "users" || index.Definition != want[i] || !index.Trigram {
			t.Errorf("index %+v", index)
		}
	}
}
