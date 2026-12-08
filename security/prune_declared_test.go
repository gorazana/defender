package security

import (
	"context"
	"errors"
	"testing"

	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/kernel/scope"
	"github.com/gorazana/defender/database/repositories"
	"github.com/gorazana/defender/internal/storetest"
)

// ADR-23 R63.2: Prune of access with keep == nil is refused while access
// declares its permissions (access.catalogue.declared); nothing is deleted.
// No list of protected owners is consulted: a name access no longer
// declares is pruned.
func TestPruneOfAccessRefusesDeclaredPermissions(t *testing.T) {
	store := storetest.Open(t, nil)
	declared := []coresecurity.Permission{
		{Name: "access.users.view", Label: "view users", Available: coresecurity.Everywhere},
		{Name: "access.users.update", Label: "update users", Available: coresecurity.Everywhere},
	}
	names := map[string]bool{}
	for _, p := range declared {
		names[p.Name] = true
	}
	catalogue := repositories.Catalogue{Declared: func(context.Context) (map[string]bool, error) { return names, nil }}
	for _, tenant := range []scope.TenantID{0, 7} {
		ctx := scope.WithTenant(context.Background(), tenant)
		if _, err := catalogue.Sync(ctx, "access", append(declared, coresecurity.Permission{Name: "access.legacy.view", Label: "legacy", Available: coresecurity.Everywhere})); err != nil {
			t.Fatal(err)
		}
		before := store.Writes()
		for _, apply := range []bool{false, true} {
			_, err := catalogue.Prune(ctx, "access", nil, apply)
			var e *errs.Error
			if errs.KindOf(err) != errs.Conflict || errs.CodeOf(err) != "access.catalogue.declared" || !errors.As(err, &e) || len(e.Fields) != 1 || e.Fields[0].Message != "access.users.update" {
				t.Fatalf("realm %d: Prune(access, nil, %v) = %v", tenant, apply, err)
			}
		}
		if store.Writes() != before {
			t.Fatalf("realm %d: a refused Prune wrote", tenant)
		}
		pruned, err := catalogue.Prune(ctx, "access", []string{"access.users.view", "access.users.update"}, true)
		if err != nil || pruned.Permissions != 1 {
			t.Fatalf("realm %d: pruning the undeclared leftover = %+v, %v", tenant, pruned, err)
		}
	}
}
