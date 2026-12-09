package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/orm"
	"github.com/goravel/framework/contracts/database/schema"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/migrations"
)

// DropMemberPasswordChangeRequired removes forced password change from
// tenant accounts (ADR-23 R62.6): a flagged account's admin-known password
// is replaced with the hash of a discarded random secret (its credential
// stamp rotates) and its sessions end, then the column goes. Its owner
// needs a reset link.
func DropMemberPasswordChangeRequired() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261208000100_drop_member_password_change_required", Up: func(ctx context.Context, s schema.Schema) error {
		has, err := coredatabase.ColumnExists(s, "member_users", "password_change_required")
		if err != nil || !has {
			return err
		}
		if err := s.Orm().WithContext(ctx).Transaction(func(tx orm.Query) error {
			return migrations.ForgetAdminKnownPasswords(tx, "member_users", "member_account_sessions", true, facades.Hash().Make)
		}); err != nil {
			return err
		}
		return s.Table("member_users", func(t schema.Blueprint) {
			t.DropColumn("password_change_required")
		})
	}}
}
