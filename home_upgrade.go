package defender

import (
	"context"
	"strings"

	"github.com/goravel/framework/contracts/database/orm"
	"github.com/gorazana/core/authz/permissionset"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/core/kernel/errs"
	"github.com/gorazana/core/module"
)

// Upgrade carries forward the installation's existing Home grants at the
// step-5 ownership change (R33.3). The upgrade engine records the new
// version only after this succeeds; retries must not duplicate grants.
func (packageDescriptor) Upgrade(ctx context.Context, from, to module.Version) error {
	cutover := module.Version{Minor: 5}
	if from.Compare(cutover) >= 0 || to.Compare(cutover) < 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	defer permissionset.Forget(ctx)
	store := facades.Orm().WithContext(ctx)
	cfg := store.Config()
	table := func(name string) string {
		physical := quoteHomeUpgradeIdentifier(cfg.Prefix + name)
		if cfg.Driver == "PostgreSQL" && cfg.Schema != "" {
			physical = quoteHomeUpgradeIdentifier(cfg.Schema) + "." + physical
		}
		return physical
	}
	return store.Transaction(func(tx orm.Query) error {
		// Neither declaration nor ownership is invented here. Core's
		// seeder must already have materialized its own permission.
		var permissions []struct {
			ID           uint
			Name, Module string
		}
		if err := tx.Raw("SELECT id, name, module FROM "+table("permissions")+" WHERE name IN (?, ?)", "access.dashboard.view", "core.home.view").Scan(&permissions); err != nil {
			return err
		}
		var source, target uint
		for _, permission := range permissions {
			switch {
			case permission.Name == "core.home.view" && permission.Module == "core":
				target = permission.ID
			case permission.Name == "access.dashboard.view" && permission.Module == "access":
				source = permission.ID
			}
		}
		if target == 0 {
			return errs.New(errs.Unavailable, "access.permissions.home_unavailable", "access.access_unavailable")
		}
		if source == 0 {
			return nil // No old permission to carry forward.
		}
		for _, grant := range []struct{ table, principal string }{
			{"permission_role", "role_id"}, {"permission_user", "user_id"},
		} {
			name, principal := table(grant.table), grant.principal
			// Select only the existing assignment's principal. No role,
			// membership, user, permission row or unrelated grant is changed.
			// NOT EXISTS also avoids attempted inserts on a successful retry.
			statement := "INSERT INTO " + name + " (permission_id, " + principal + ") " +
				"SELECT ?, previous." + principal + " FROM " + name + " AS previous " +
				"WHERE previous.permission_id = ? AND NOT EXISTS (" +
				"SELECT 1 FROM " + name + " AS existing WHERE existing.permission_id = ? " +
				"AND existing." + principal + " = previous." + principal + ") " +
				"ON CONFLICT (permission_id, " + principal + ") DO NOTHING"
			if _, err := tx.Exec(statement, target, source, target); err != nil {
				return err
			}
		}
		return nil
	})
}

func quoteHomeUpgradeIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
