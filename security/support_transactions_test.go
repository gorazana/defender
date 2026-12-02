package security

import (
	"testing"

	"github.com/gorazana/core/kernel/errs"
)

func TestSupportCheckerRequiresTransactionPermissionCapability(t *testing.T) {
	inner := &humanChecker{allowed: map[uint]bool{7: true}}
	checker := SupportChecker{Inner: inner}
	allowed, err := checker.AllowsInTenantTransaction(t.Context(), nil, 7, "access.users.view")
	if allowed || errs.KindOf(err) != errs.Unavailable {
		t.Fatalf("missing transaction permission capability = %v, %v", allowed, err)
	}
	if len(inner.singles) != 0 || len(inner.batches) != 0 {
		t.Fatal("transaction permission check fell back to an independent lookup")
	}
}
