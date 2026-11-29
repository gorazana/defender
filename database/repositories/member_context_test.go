package repositories

import (
	"context"
	"errors"
	"testing"
	"time"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/domain"
)

// MAINT-008: repositories built for a request honour each call's own
// cancellation and deadline, and refuse a context of another tenant (or of
// none) instead of switching tenant.
func TestMemberRepositoriesHonourPerCallContext(t *testing.T) {
	p, a, b := memberTestDB(t)
	users, roles, permissions, checker, err := p.open(a)
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{Name: "Member", Email: "member@example.test", PasswordHash: "synthetic-hash"}
	if err := users.CreateWithAccess(a, user, contracts.UserAccess{}); err != nil {
		t.Fatal(err)
	}

	calls := map[string]func(context.Context) error{
		"Get":        func(ctx context.Context) error { _, err := users.Get(ctx, user.ID); return err },
		"GetMany":    func(ctx context.Context) error { _, err := users.GetMany(ctx, []uint{user.ID}); return err },
		"Credential": func(ctx context.Context) error { _, _, err := users.Credential(ctx, user.ID); return err },
		"EmailTaken": func(ctx context.Context) error { _, err := users.EmailTaken(ctx, user.Email, 0); return err },
		"Count":      func(ctx context.Context) error { _, err := users.Count(ctx); return err },
		"Search": func(ctx context.Context) error {
			_, err := users.Search(ctx, contracts.UserQuery{Page: 1, PerPage: 10})
			return err
		},
		"SetStatus":   func(ctx context.Context) error { return users.SetStatus(ctx, []uint{user.ID}, domain.StatusActive, 0) },
		"Roles.List":  func(ctx context.Context) error { _, err := roles.List(ctx); return err },
		"Permissions": func(ctx context.Context) error { _, err := permissions.All(ctx); return err },
		"Allows": func(ctx context.Context) error {
			_, err := checker.Allows(ctx, user.ID, "access.users.view")
			return err
		},
	}
	cancelled, cancel := context.WithCancel(a)
	cancel()
	expired, stop := context.WithDeadline(a, time.Now().Add(-time.Second))
	defer stop()
	other := b // tenant 2's scope
	for name, call := range calls {
		if err := call(a); err != nil {
			t.Errorf("%s with the request's own context: %v", name, err)
		}
		if err := call(cancelled); !errors.Is(err, context.Canceled) {
			t.Errorf("%s ignored a cancelled call context: %v", name, err)
		}
		if err := call(expired); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s ignored an expired call deadline: %v", name, err)
		}
		if err := call(other); !errors.Is(err, coredatabase.ErrScopeChanged) {
			t.Errorf("%s accepted another tenant's context: %v", name, err)
		}
		if err := call(context.Background()); !errors.Is(err, coredatabase.ErrScopeChanged) {
			t.Errorf("%s accepted a context without a tenant scope: %v", name, err)
		}
	}
	// The account is still the tenant's own and unchanged.
	if active, hash, err := users.Credential(a, user.ID); err != nil || !active || hash != "synthetic-hash" {
		t.Fatalf("credential %t %q %v", active, hash, err)
	}
}
