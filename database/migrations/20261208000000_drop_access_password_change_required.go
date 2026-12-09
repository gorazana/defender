package migrations

import (
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/goravel/framework/contracts/database/orm"
	"github.com/goravel/framework/contracts/database/schema"

	"github.com/gorazana/core/facades"
)

// DropPasswordChangeRequired removes forced password change (ADR-23 R62.6).
// An account still flagged holds a password an administrator once saw: its
// hash is first replaced with the hash of a discarded random secret, which
// rotates its credential stamp, and its sessions end. Its owner needs a
// reset link. Then the column goes.
type DropPasswordChangeRequired struct{}

func (*DropPasswordChangeRequired) Signature() string {
	return "20261208000000_drop_access_password_change_required"
}

func (*DropPasswordChangeRequired) Up() error {
	s := facades.Schema()
	if !s.HasColumn("users", "password_change_required") {
		return nil
	}
	if err := facades.Orm().Transaction(func(tx orm.Query) error {
		return ForgetAdminKnownPasswords(tx, "users", "account_sessions", false, facades.Hash().Make)
	}); err != nil {
		return err
	}
	return s.Table("users", func(table schema.Blueprint) {
		table.DropColumn("password_change_required")
	})
}

// Down restores the column with every account unflagged (the discarded
// secrets are never brought back), so that rolling back
// 20261125000000_add_access_password_change_required can drop it again.
func (*DropPasswordChangeRequired) Down() error {
	s := facades.Schema()
	if s.HasColumn("users", "password_change_required") {
		return nil
	}
	return s.Table("users", func(table schema.Blueprint) {
		table.Boolean("password_change_required").Default(false)
	})
}

// ForgetAdminKnownPasswords gives every account of users flagged
// password_change_required the hash of its own discarded random secret and
// ends its open sessions in sessions. The flag column must still exist.
// Shared with the tenant migration (scoped: rows are keyed by tenant_id and
// id).
func ForgetAdminKnownPasswords(tx orm.Query, users, sessions string, scoped bool, hasher func(string) (string, error)) error {
	var rows []struct {
		TenantID uint
		ID       uint
	}
	columns := []string{"id"}
	if scoped {
		columns = append(columns, "tenant_id")
	}
	if err := tx.Table(users).Select(columns...).Where("password_change_required = ?", true).Get(&rows); err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, row := range rows {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		hash, err := hasher(base64.RawURLEncoding.EncodeToString(secret))
		if err != nil {
			return err
		}
		account, open := tx.Table(users).Where("id = ?", row.ID), tx.Table(sessions).Where("user_id = ? AND ended_at IS NULL", row.ID)
		if scoped {
			account, open = account.Where("tenant_id = ?", row.TenantID), open.Where("tenant_id = ?", row.TenantID)
		}
		if _, err := account.Update(map[string]any{"password": hash, "password_changed_at": now, "password_change_required": false}); err != nil {
			return err
		}
		if _, err := open.Update(map[string]any{"ended_at": now.UnixMilli(), "ended_reason": "password_changed"}); err != nil {
			return err
		}
	}
	return nil
}
