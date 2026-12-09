package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/orm"
	"github.com/goravel/framework/contracts/database/schema"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/defender/database/migrations"
)

// GrantMemberResetPassword gives access.users.reset_password to every
// tenant role and account that holds access.users.update (ADR-23 R62.4).
func GrantMemberResetPassword() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261208000300_grant_member_reset_password", Up: func(ctx context.Context, s schema.Schema) error {
		if !s.HasTable("member_permissions") {
			return nil
		}
		return s.Orm().WithContext(ctx).Transaction(func(tx orm.Query) error {
			return migrations.GrantAlongside(tx, true)
		})
	}}
}
