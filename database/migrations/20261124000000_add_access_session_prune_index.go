package migrations

import (
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
)

// AddSessionPruneIndex indexes the session index by (ended_at,
// last_seen_at) for the access.sessions_prune job: open entries idle past
// the session lifetime (ended_at IS NULL, last_seen_at below a bound) and
// ended entries past the retention (ended_at below a bound) are both a
// range of it, so pruning never scans the whole sign-in history.
type AddSessionPruneIndex struct{}

func (*AddSessionPruneIndex) Signature() string {
	return "20261124000000_add_access_session_prune_index"
}

var sessionPruneIndex = []string{"ended_at", "last_seen_at"}

func (*AddSessionPruneIndex) Up() error {
	return coredatabase.EnsureIndexes(facades.Schema(), "account_sessions", sessionPruneIndex)
}

func (*AddSessionPruneIndex) Down() error {
	return coredatabase.DropIndexes(facades.Schema(), "account_sessions", sessionPruneIndex)
}
