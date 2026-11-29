package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	corecontracts "github.com/gorazana/core/contracts"
	coredatabase "github.com/gorazana/core/database"
)

// AddMemberSearchIndexes adds PostgreSQL-only trigram (GIN, pg_trgm) indexes
// for tenant account search (PERF-F15e). The search query in
// repositories/member_users.go (Search) filters with
// LOWER(name) LIKE ? OR LOWER(email) LIKE ?, so there is one index per
// predicate. The index expressions must equal the query's LOWER(...)
// arguments exactly, without table qualifiers: change the query and these
// indexes together. SQLite is untouched; no columns or tables are added, so
// transfer manifests are unchanged. Only the given schema is used.
func AddMemberSearchIndexes() corecontracts.TenantMigration {
	return corecontracts.TenantMigration{Signature: "20261220000400_add_member_search_indexes", Up: func(_ context.Context, s schema.Schema) error {
		return coredatabase.EnsurePostgresIndexes(s, AddMemberSearchIndexesIndexes()...)
	}}
}

// AddMemberSearchIndexesIndexes lists the indexes, exported for tests and
// documentation.
func AddMemberSearchIndexesIndexes() []coredatabase.PostgresIndex {
	return []coredatabase.PostgresIndex{
		coredatabase.TrigramIndex("member_users", "name", "name"),   // member_users_name_trgm_index
		coredatabase.TrigramIndex("member_users", "email", "email"), // member_users_email_trgm_index
	}
}
