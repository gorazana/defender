package postgres_test

import (
	"os"
	"strconv"
	"testing"

	"app/tests/packages/access/feature/sessions/pruning/fixture"
)

// PERF-02: the same scenario on a disposable PostgreSQL database.
func TestSessionPruningPostgreSQL(t *testing.T) {
	dsn := os.Getenv("SESSIONS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SESSIONS_TEST_POSTGRES_DSN not set: requires a disposable PostgreSQL database")
	}
	fixture.Run(t, dsn)
}

// Measurement for the progress log (not part of the suite):
// SESSIONS_PRUNE_MEASURE=<entries per realm> with SESSIONS_TEST_POSTGRES_DSN.
func TestMeasureSessionPruningPostgreSQL(t *testing.T) {
	dsn := os.Getenv("SESSIONS_TEST_POSTGRES_DSN")
	n, _ := strconv.Atoi(os.Getenv("SESSIONS_PRUNE_MEASURE"))
	if dsn == "" || n <= 0 {
		t.Skip("SESSIONS_TEST_POSTGRES_DSN and SESSIONS_PRUNE_MEASURE not set: measurement only")
	}
	fixture.Measure(t, dsn, n)
}
