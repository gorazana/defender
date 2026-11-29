package gates_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/gates"

	"github.com/goravel/framework/auth/access"
	contractsaccess "github.com/goravel/framework/contracts/auth/access"
	mocklog "github.com/goravel/framework/mocks/log"
)

func TestPermissionsRequireExplicitGrant(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		name := "denied without grant"
		if allowed {
			name = "allowed with grant"
		}
		t.Run(name, func(t *testing.T) {
			gate := permissionGate(t, sessionFunc(func(context.Context) (uint, error) {
				return 37, nil
			}), checkerFunc(func(_ context.Context, id uint, permission string) (bool, error) {
				if id != 37 || permission != "access.users.view" {
					t.Fatalf("unexpected permission lookup: user %d, ability %q", id, permission)
				}
				return allowed, nil
			}), "access.users.view")

			response := gate.Inspect("access.users.view", nil)
			if response.Allowed() != allowed {
				t.Fatalf("allowed = %v, want %v", response.Allowed(), allowed)
			}
			if !allowed && response.Message() != "Permission is required." {
				t.Fatalf("unexpected denial: %q", response.Message())
			}
		})
	}
}

func TestPermissionsRejectMissingIdentityBeforeLookup(t *testing.T) {
	for _, test := range []struct {
		name string
		id   uint
		err  error
	}{
		{name: "anonymous", err: contracts.ErrUserNotFound},
		{name: "session error", id: 37, err: errors.New("session unavailable")},
		{name: "zero identity"},
	} {
		t.Run(test.name, func(t *testing.T) {
			gate := permissionGate(t, sessionFunc(func(context.Context) (uint, error) {
				return test.id, test.err
			}), checkerFunc(func(context.Context, uint, string) (bool, error) {
				t.Fatal("permission lookup must not run without a valid identity")
				return true, nil
			}), "access.users.view")

			response := gate.Inspect("access.users.view", nil)
			if response.Allowed() || response.Message() != "Authentication is required." {
				t.Fatalf("unexpected authentication response: allowed=%v, message=%q", response.Allowed(), response.Message())
			}
		})
	}
}

func TestEachDefinitionChecksItsOwnPermission(t *testing.T) {
	gate := permissionGate(t, sessionFunc(func(context.Context) (uint, error) {
		return 37, nil
	}), checkerFunc(func(_ context.Context, _ uint, permission string) (bool, error) {
		return permission == "access.users.view", nil
	}), "access.users.view", "access.users.create")

	if !gate.Allows("access.users.view", nil) {
		t.Fatal("the granted view permission was denied")
	}
	if gate.Allows("access.users.create", nil) {
		t.Fatal("the ungranted create permission was allowed")
	}
}

func TestUnregisteredPermissionIsDeniedWithoutLookup(t *testing.T) {
	gate := permissionGate(t, sessionFunc(func(context.Context) (uint, error) {
		t.Fatal("an unknown ability must not resolve a session")
		return 37, nil
	}), checkerFunc(func(context.Context, uint, string) (bool, error) {
		t.Fatal("an unknown ability must not query permissions")
		return true, nil
	}), "access.users.view")

	if gate.Allows("access.users.delete", nil) {
		t.Fatal("an unregistered permission was allowed")
	}
}

func TestPermissionRevocationIsCheckedImmediately(t *testing.T) {
	granted := true
	gate := permissionGate(t, sessionFunc(func(context.Context) (uint, error) {
		return 37, nil
	}), checkerFunc(func(context.Context, uint, string) (bool, error) {
		return granted, nil
	}), "access.users.view")

	if !gate.Allows("access.users.view", nil) {
		t.Fatal("the initial grant was denied")
	}
	granted = false
	if gate.Allows("access.users.view", nil) {
		t.Fatal("a revoked grant remained allowed")
	}
}

func TestPermissionLookupErrorIsLoggedAndDenied(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		name := "error with denied result"
		if allowed {
			name = "error with allowed result"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			lookupError := errors.New("database unavailable")
			logger := mocklog.NewLog(t)
			logger.EXPECT().WithContext(ctx).Return(logger).Once()
			logger.EXPECT().Errorf("Permission lookup failed: %v", lookupError).Once()
			gate := access.NewGate(ctx)
			gates.RegisterPermissions(gate, []corecontracts.PermissionDefinition{{Module: "access", Name: "access.users.view"}},
				sessionFunc(func(context.Context) (uint, error) { return 37, nil }),
				checkerFunc(func(context.Context, uint, string) (bool, error) { return allowed, lookupError }), logger)

			response := gate.Inspect("access.users.view", nil)
			if response.Allowed() || response.Message() != "Permission is required." {
				t.Fatalf("lookup failure did not fail closed: allowed=%v, message=%q", response.Allowed(), response.Message())
			}
		})
	}
}

func TestPermissionChecksUseEachRequestContext(t *testing.T) {
	type actorKey struct{}
	first := context.WithValue(context.Background(), actorKey{}, uint(37))
	second := context.WithValue(context.Background(), actorKey{}, uint(81))
	gate := permissionGate(t, sessionFunc(func(ctx context.Context) (uint, error) {
		return ctx.Value(actorKey{}).(uint), nil
	}), checkerFunc(func(ctx context.Context, id uint, _ string) (bool, error) {
		if id != ctx.Value(actorKey{}).(uint) {
			t.Fatalf("identity %d came from a different request context", id)
		}
		return id == 37, nil
	}), "access.users.view")
	firstGate := gate.WithContext(first)
	secondGate := gate.WithContext(second)

	if !firstGate.Allows("access.users.view", nil) {
		t.Fatal("the first request's grant was denied")
	}
	if secondGate.Allows("access.users.view", nil) {
		t.Fatal("the first request's identity leaked into the second request")
	}
	if !firstGate.Allows("access.users.view", nil) {
		t.Fatal("the second request replaced the first request's context")
	}
}

func permissionGate(t *testing.T, sessions contracts.Session, checker corecontracts.PermissionChecker, names ...string) contractsaccess.Gate {
	t.Helper()
	definitions := make([]corecontracts.PermissionDefinition, len(names))
	for i, name := range names {
		definitions[i] = corecontracts.PermissionDefinition{Module: strings.SplitN(name, ".", 2)[0], Name: name}
	}
	gate := access.NewGate(context.Background())
	gates.RegisterPermissions(gate, definitions, sessions, checker, mocklog.NewLog(t))
	return gate
}

type sessionFunc func(context.Context) (uint, error)

func (f sessionFunc) UserID(ctx context.Context) (uint, error) { return f(ctx) }
func (sessionFunc) Login(context.Context, uint) error          { panic("unexpected login") }
func (sessionFunc) Logout(context.Context) error               { panic("unexpected logout") }

type checkerFunc func(context.Context, uint, string) (bool, error)

func (f checkerFunc) Allows(ctx context.Context, id uint, permission string) (bool, error) {
	return f(ctx, id, permission)
}
