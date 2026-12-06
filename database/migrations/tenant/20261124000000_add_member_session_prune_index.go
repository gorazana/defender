package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	coredatabase "github.com/gorazana/core/database"
)

// AddMemberSessionPruneIndex indexes member_account_sessions by (tenant_id,
// ended_at, last_seen_at) for the access.sessions_prune job, which works one
// tenant at a time. The index adds no columns.
func AddMemberSessionPruneIndex() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261124000000_add_member_session_prune_index", Up: func(_ context.Context, s schema.Schema) error {
		return coredatabase.EnsureIndexes(s, "member_account_sessions", []string{"tenant_id", "ended_at", "last_seen_at"})
	}}
}
