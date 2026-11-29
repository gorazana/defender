package quota_test

import (
	"testing"

	"app/tests/packages/access/feature/recovery/quota/fixture"
)

// A2: simultaneous reset requests for one person send at most the issue
// limit of links, on SQLite.
func TestRecoveryIssueLimitIsAtomicOnSQLite(t *testing.T) { fixture.Run(t, "") }
