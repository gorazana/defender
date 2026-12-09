package migrations_test

import (
	"testing"

	"github.com/goravel/framework/contracts/database/orm"

	"github.com/gorazana/core/facades"
	"github.com/gorazana/defender/database/migrations"
	"github.com/gorazana/defender/internal/storetest"
)

func hashOf(secret string) (string, error) { return "hashed:" + secret, nil }

// ADR-23 R62.6: an account flagged password_change_required holds a
// password an administrator once saw. The migration replaces it with the
// hash of a discarded secret (its credential stamp rotates) and ends its
// sessions; other accounts are untouched. The column then goes.
func TestDropForgetsAdminKnownPasswords(t *testing.T) {
	store := storetest.Open(t, nil)
	store.Exec(t, `ALTER TABLE users ADD COLUMN password_change_required BOOLEAN DEFAULT 0`)
	store.Exec(t, `ALTER TABLE member_users ADD COLUMN password_change_required BOOLEAN DEFAULT 0`)
	store.Exec(t, `INSERT INTO users(id,name,email,password,password_change_required) VALUES(1,'Flagged','flagged@example.test','admin-known',1),(2,'Own','own@example.test','own',0)`)
	store.Exec(t, `INSERT INTO account_sessions(id,user_id,created_at,last_seen_at) VALUES('a',1,0,0),('b',2,0,0)`)
	// Two tenants of one store, with the same account ids.
	store.Exec(t, `INSERT INTO member_users(tenant_id,id,name,email,password,password_change_required) VALUES(7,1,'Flagged','flagged@example.test','admin-known',1),(8,1,'Own','own@example.test','own',0)`)
	store.Exec(t, `INSERT INTO member_account_sessions(tenant_id,id,user_id,created_at,last_seen_at) VALUES(7,'a',1,0,0),(8,'a',1,0,0)`)
	for _, realm := range []struct {
		users, sessions string
		scoped          bool
	}{{"users", "account_sessions", false}, {"member_users", "member_account_sessions", true}} {
		if err := facades.Orm().Transaction(func(tx orm.Query) error {
			return migrations.ForgetAdminKnownPasswords(tx, realm.users, realm.sessions, realm.scoped, hashOf)
		}); err != nil {
			t.Fatal(err)
		}
	}
	var rows []struct {
		Email, Password string
		Flag            bool `gorm:"column:password_change_required"`
	}
	for _, table := range []string{"users", "member_users"} {
		if err := store.DB.Raw(`SELECT email, password, password_change_required FROM ` + table + ` ORDER BY email`).Scan(&rows).Error; err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			switch row.Email {
			case "flagged@example.test":
				if row.Password == "admin-known" || len(row.Password) < len("hashed:")+40 || row.Flag {
					t.Fatalf("%s: the admin-known password still works: %+v", table, row)
				}
			case "own@example.test":
				if row.Password != "own" {
					t.Fatalf("%s: an account with its own password changed: %+v", table, row)
				}
			}
		}
	}
	var open []struct {
		TenantID uint
		UserID   uint
	}
	if err := store.DB.Raw(`SELECT 0 AS tenant_id, user_id FROM account_sessions WHERE ended_at IS NULL UNION ALL SELECT tenant_id, user_id FROM member_account_sessions WHERE ended_at IS NULL ORDER BY 1, 2`).Scan(&open).Error; err != nil {
		t.Fatal(err)
	}
	if len(open) != 2 || open[0] != (struct{ TenantID, UserID uint }{0, 2}) || open[1] != (struct{ TenantID, UserID uint }{8, 1}) {
		t.Fatalf("open sessions = %+v; want only the unflagged accounts'", open)
	}
}

// ADR-23 R62.4: access.users.reset_password goes to every role and account
// that holds access.users.update, in the installation and in every tenant
// of a store; a second run changes nothing.
func TestResetPasswordIsGrantedAlongsideUpdate(t *testing.T) {
	store := storetest.Open(t, nil)
	store.Exec(t, `INSERT INTO permissions(id,name,module,description) VALUES(1,'access.users.update','access','update'),(2,'access.users.view','access','view')`)
	store.Exec(t, `INSERT INTO permission_role(permission_id,role_id) VALUES(1,10),(2,11)`)
	store.Exec(t, `INSERT INTO permission_user(permission_id,user_id) VALUES(1,20)`)
	store.Exec(t, `INSERT INTO member_permissions(tenant_id,id,name,module,description) VALUES(7,1,'access.users.update','access','update'),(8,5,'access.users.view','access','view')`)
	store.Exec(t, `INSERT INTO member_permission_role(tenant_id,permission_id,role_id) VALUES(7,1,10)`)
	store.Exec(t, `INSERT INTO member_permission_user(tenant_id,permission_id,user_id) VALUES(7,1,20)`)
	for range 2 {
		for _, scoped := range []bool{false, true} {
			if err := facades.Orm().Transaction(func(tx orm.Query) error { return migrations.GrantAlongside(tx, scoped) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	count := func(query string) int64 {
		var n int64
		if err := store.DB.Raw(query).Scan(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	reset := `(SELECT id FROM permissions WHERE name = 'access.users.reset_password')`
	if n := count(`SELECT COUNT(*) FROM permission_role WHERE role_id = 10 AND permission_id = ` + reset); n != 1 {
		t.Fatalf("installation role grants = %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM permission_user WHERE user_id = 20 AND permission_id = ` + reset); n != 1 {
		t.Fatalf("installation direct grants = %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM permission_role WHERE role_id = 11 AND permission_id = ` + reset); n != 0 {
		t.Fatal("a role without access.users.update gained the permission")
	}
	memberReset := `(SELECT id FROM member_permissions WHERE tenant_id = 7 AND name = 'access.users.reset_password')`
	if n := count(`SELECT COUNT(*) FROM member_permission_role WHERE tenant_id = 7 AND role_id = 10 AND permission_id = ` + memberReset); n != 1 {
		t.Fatalf("tenant role grants = %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM member_permission_user WHERE tenant_id = 7 AND user_id = 20 AND permission_id = ` + memberReset); n != 1 {
		t.Fatalf("tenant direct grants = %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM member_permissions WHERE tenant_id = 8 AND name = 'access.users.reset_password'`); n != 0 {
		t.Fatal("a tenant without access.users.update gained the permission")
	}
}
