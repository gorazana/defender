package security

import (
	"context"
	"testing"

	"github.com/gorazana/core/authz/permissionset"
)

// A credential change inside a request (forgetValidated, which
// rememberCredential calls after storing a new stamp) drops the request's
// permission sets (PERF-F4).
func TestForgetValidatedDropsPermissionSets(t *testing.T) {
	request := newFakeRequest()
	request.parent = permissionset.With(context.Background())
	cache := permissionset.From(request)
	if cache == nil {
		t.Fatal("no cache on the request")
	}
	before := cache.Generation()
	forgetValidated(request, "user")
	if cache.Generation() != before+1 {
		t.Fatalf("generation = %d, want %d", cache.Generation(), before+1)
	}
	// Without a cache it is a no-op.
	forgetValidated(newFakeRequest(), "user")
}
