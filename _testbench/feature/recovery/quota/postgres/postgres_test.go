package postgres_test

import (
	"os"
	"testing"

	"app/tests/packages/access/feature/recovery/quota/fixture"
)

// A2: the same burst on a disposable PostgreSQL database.
func TestRecoveryIssueLimitIsAtomicOnPostgreSQL(t *testing.T) {
	dsn := os.Getenv("RECOVERY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("RECOVERY_TEST_POSTGRES_DSN not set: requires a disposable PostgreSQL database")
	}
	fixture.Run(t, dsn)
}
