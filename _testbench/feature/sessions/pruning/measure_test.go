package pruning_test

import (
	"os"
	"strconv"
	"testing"
)

func measureSize(t *testing.T) int {
	n, _ := strconv.Atoi(os.Getenv("SESSIONS_PRUNE_MEASURE"))
	if n <= 0 {
		t.Skip("SESSIONS_PRUNE_MEASURE not set: measurement only")
	}
	return n
}
