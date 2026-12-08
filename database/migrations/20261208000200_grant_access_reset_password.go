package migrations

import (
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/goravel/framework/contracts/database/orm"

	"github.com/gorazana/core/facades"
)

// The permission that sends another person a password reset link (ADR-23
// R62.4). access.users.update no longer covers resets.
const (
	resetPasswordPermission = "access.users.reset_password"
	resetPasswordLabel      = "Send another person a password reset link"
	updateUsersPermission   = "access.users.update"
)

// GrantResetPassword gives access.users.reset_password to every
// installation role and account that holds access.users.update, so no
// administrator loses the ability to recover an account (ADR-23 R62.4). The
// catalogue row is created when Sync has not created it yet; Sync keeps it.
type GrantResetPassword struct{}

func (*GrantResetPassword) Signature() string {
	return "20261208000200_grant_access_reset_password"
}

func (*GrantResetPassword) Up() error {
	if !facades.Schema().HasTable("permissions") {
		return nil
	}
	return facades.Orm().Transaction(func(tx orm.Query) error {
		return GrantAlongside(tx, false)
	})
}

func (*GrantResetPassword) Down() error { return nil }

// GrantAlongside grants access.users.reset_password next to every grant of
// access.users.update, in the installation tables or (scoped) in every
// tenant of a store's member tables. It is idempotent.
func GrantAlongside(tx orm.Query, scoped bool) error {
	prefix := ""
	if scoped {
		prefix = "member_"
	}
	var sources []struct {
		TenantID uint
		ID       uint
	}
	columns := []string{"id"}
	if scoped {
		columns = append(columns, "tenant_id")
	}
	if err := tx.Table(prefix+"permissions").Select(columns...).Where("name = ?", updateUsersPermission).Get(&sources); err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, source := range sources {
		inRealm := func(query orm.Query) orm.Query {
			if scoped {
				return query.Where("tenant_id = ?", source.TenantID)
			}
			return query
		}
		var targets []struct{ ID uint }
		if err := inRealm(tx.Table(prefix+"permissions")).Select("id").Where("name = ?", resetPasswordPermission).Get(&targets); err != nil {
			return err
		}
		var target uint
		if len(targets) > 0 {
			target = targets[0].ID
		} else {
			row := map[string]any{"name": resetPasswordPermission, "module": "access", "description": resetPasswordLabel, "created_at": now, "updated_at": now}
			if scoped {
				id, err := randomID()
				if err != nil {
					return err
				}
				row["tenant_id"], row["id"] = source.TenantID, id
			}
			if err := tx.Table(prefix + "permissions").Create(row); err != nil {
				return err
			}
			if err := inRealm(tx.Table(prefix+"permissions")).Select("id").Where("name = ?", resetPasswordPermission).Get(&targets); err != nil {
				return err
			}
			if len(targets) == 0 {
				continue
			}
			target = targets[0].ID
		}
		for _, grant := range []struct{ table, principal string }{{"permission_role", "role_id"}, {"permission_user", "user_id"}} {
			var holders []uint
			if err := inRealm(tx.Table(prefix+grant.table)).Where("permission_id = ?", source.ID).Pluck(grant.principal, &holders); err != nil {
				return err
			}
			for _, holder := range holders {
				exists, err := inRealm(tx.Table(prefix+grant.table)).Where("permission_id = ? AND "+grant.principal+" = ?", target, holder).Exists()
				if err != nil {
					return err
				}
				if exists {
					continue
				}
				row := map[string]any{"permission_id": target, grant.principal: holder}
				if scoped {
					row["tenant_id"] = source.TenantID
				}
				if err := tx.Table(prefix + grant.table).Create(row); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// randomID is a tenant row id as the member repositories make them.
func randomID() (uint, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return uint(binary.BigEndian.Uint64(b[:])&((1<<62)-1)) + 1, nil
}
