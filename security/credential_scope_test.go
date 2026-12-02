package security

import (
	"context"
	"errors"
	"testing"

	"github.com/gorazana/core/authz/permissionset"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/core/requestmemo"
)

func TestValidatedIdentityUsesTheCurrentPermissionSnapshot(t *testing.T) {
	for _, transition := range []string{"same tenant new store", "permission generation"} {
		for _, firstUnavailable := range []bool{false, true} {
			name := transition + "/cached success"
			if firstUnavailable {
				name = transition + "/cached failure"
			}
			t.Run(name, func(t *testing.T) {
				stubCredentialMatch(t)
				const guard = "tenant_3"
				request := newFakeRequest()
				request.parent = scope.WithTenant(permissionset.With(requestmemo.With(t.Context())), 3)
				request.req.session.values[credentialKey(guard)] = "stamp"
				original := permissionset.From(request)
				unavailable := firstUnavailable
				cause := errors.New("synthetic store failure")
				calls := 0
				validate := func() (uint, error) {
					if id, hit, err := cachedIdentity(request, guard, "7"); hit {
						return id, err
					}
					return validateSession(request, guard, "7", 7,
						func() (bool, string, error) {
							calls++
							if unavailable {
								return false, "", cause
							}
							return true, "hash", nil
						}, func() (bool, error) { return true, nil })
				}
				check := func() {
					t.Helper()
					for range 10 {
						id, err := validate()
						if unavailable {
							if id != 0 || errs.KindOf(err) != errs.Unavailable || !errors.Is(err, cause) {
								t.Fatalf("store failure = %d, %v", id, err)
							}
						} else if err != nil || id != 7 {
							t.Fatalf("active account = %d, %v", id, err)
						}
					}
				}
				check()
				if calls != 1 {
					t.Fatalf("initial snapshot used %d credential lookups; want 1", calls)
				}
				if transition == "same tenant new store" {
					// Tenancy's WithStore replaces both caches for another
					// physical store without replacing the tenant or HTTP values.
					request.parent = permissionset.With(requestmemo.With(request.parent))
					if permissionset.From(request) == original || scope.From(request).Tenant != 3 {
						t.Fatal("fixture did not replace the store cache while retaining the tenant")
					}
				} else {
					permissionset.Forget(request)
				}
				if _, retained := request.values[validatedKey{guard}]; !retained {
					t.Fatal("fixture unexpectedly removed the old HTTP credential cache entry")
				}
				unavailable = !unavailable
				check()
				if calls != 2 {
					t.Fatalf("new snapshot used %d total credential lookups; want 2", calls)
				}
				forgetValidated(request, guard)
				if _, hit, _ := cachedIdentity(request, guard, "7"); hit {
					t.Fatal("credential mutation retained the validated result")
				}
			})
		}
	}
}

func TestCachedIdentityStillRejectsAChangedCredentialStamp(t *testing.T) {
	request := newFakeRequest()
	request.parent = permissionset.With(context.Background())
	cacheIdentity(request, "user", "7", 7)
	if id, hit, err := cachedIdentity(request, "user", "7"); !hit || id != 7 || err != nil {
		t.Fatalf("validated identity = %d, %v, %v", id, hit, err)
	}
	request.req.session.values[credentialKey("user")] = "changed-stamp"
	if _, hit, _ := cachedIdentity(request, "user", "7"); hit {
		t.Fatal("changed credential stamp reused the validated identity")
	}
}
