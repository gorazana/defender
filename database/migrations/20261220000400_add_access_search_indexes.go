package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
)

// AddSearchIndexes adds PostgreSQL-only trigram (GIN, pg_trgm) indexes for
// landlord account search (PERF-F15e). The search query in
// repositories/user_directory.go (Search) filters with
// LOWER(name) LIKE ? OR LOWER(email) LIKE ?, so there is one index per
// predicate and PostgreSQL combines them with a BitmapOr. The index
// expressions must equal the query's LOWER(...) arguments exactly, without
// table qualifiers: change the query and these indexes together. SQLite is
// untouched; no columns are added.
type AddSearchIndexes struct{}

func (*AddSearchIndexes) Signature() string { return "20261220000400_add_access_search_indexes" }
func (*AddSearchIndexes) Up() error         { return addSearchIndexes(facades.Schema()) }
func (*AddSearchIndexes) Down() error {
	return coredatabase.DropPostgresIndexes(facades.Schema(), SearchIndexes()...)
}

func addSearchIndexes(s schema.Schema) error {
	return coredatabase.EnsurePostgresIndexes(s, SearchIndexes()...)
}

// SearchIndexes lists the landlord account search indexes, exported for tests
// and documentation.
func SearchIndexes() []coredatabase.PostgresIndex {
	return []coredatabase.PostgresIndex{
		coredatabase.TrigramIndex("users", "name", "name"),   // users_name_trgm_index
		coredatabase.TrigramIndex("users", "email", "email"), // users_email_trgm_index
	}
}
