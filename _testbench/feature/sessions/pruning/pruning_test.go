package pruning_test

import (
	"testing"

	"app/tests/packages/access/feature/sessions/pruning/fixture"
)

// PERF-02: session index pruning in both realms, on SQLite.
func TestSessionPruningSQLite(t *testing.T) { fixture.Run(t, "") }

// Measurement for the progress log (not part of the suite):
// SESSIONS_PRUNE_MEASURE=<entries per realm> go test -run Measure -v .
func TestMeasureSessionPruningSQLite(t *testing.T) {
	n := measureSize(t)
	fixture.Measure(t, "", n)
}
