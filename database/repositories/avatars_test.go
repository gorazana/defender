package repositories

import (
	"context"
	"errors"
	"testing"

	contractsdatabase "github.com/goravel/framework/contracts/database"
	contractsorm "github.com/goravel/framework/contracts/database/orm"
	goravelgorm "github.com/goravel/framework/database/gorm"
	"github.com/goravel/sqlite"
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
	"github.com/gorazana/defender/domain"
)

type avatarTestORM struct {
	contractsorm.Orm
	query contractsorm.Query
}

func (o avatarTestORM) Transaction(fn func(contractsorm.Query) error) error {
	tx, err := o.query.BeginTransaction()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func TestAvatarsIsolateLandlordAndTenantsAndRollbackReplacement(t *testing.T) {
	p, a, b := memberTestDB(t)
	p.exec(t, `CREATE TABLE users(id INTEGER PRIMARY KEY,status TEXT,avatar_version TEXT DEFAULT '')`)
	p.exec(t, `CREATE TABLE account_avatars(user_id INTEGER PRIMARY KEY,version TEXT,media_type TEXT,content_base64 TEXT)`)
	p.exec(t, `INSERT INTO users(id,status) VALUES(7,'active')`)
	for _, tenant := range []int{1, 2} {
		p.exec(t, `INSERT INTO member_users(tenant_id,id,name,email,status) VALUES(?,7,'Avatar','avatar@example.test','active')`, tenant)
	}
	query := goravelgorm.NewQuery(context.Background(), nil, contractsdatabase.Config{Driver: "sqlite"}, p.orm, testGrammar{sqlite.NewGrammar(nil, "")}, nil, nil, nil, nil)
	realms := []accountRealm{{landlord: query, orm: avatarTestORM{query: query}}, {scoped: true, tenant: p.tenant(a)}, {scoped: true, tenant: p.tenant(b)}}
	for index, realm := range realms {
		avatar := domain.Avatar{Version: []string{"landlord", "first", "second"}[index], MediaType: "image/png", Data: []byte{byte(index)}}
		if err := realm.replaceAvatar(7, &avatar); err != nil {
			t.Fatal(err)
		}
	}
	assertVersion := func(realm accountRealm, expected string) {
		t.Helper()
		var rows []entities.AccountAvatarColumns
		if err := realm.avatars().Where("user_id = ?", 7).Find(&rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].Version != expected {
			t.Fatalf("avatar rows = %+v, want %q", rows, expected)
		}
		var versions []string
		if err := realm.users().Where("id = ?", 7).Pluck("avatar_version", &versions); err != nil {
			t.Fatal(err)
		}
		if len(versions) != 1 || versions[0] != expected {
			t.Fatalf("metadata = %v, want %q", versions, expected)
		}
	}
	assertVersion(realms[0], "landlord")
	assertVersion(realms[1], "first")
	assertVersion(realms[2], "second")
	p.exec(t, `CREATE TRIGGER reject_avatar BEFORE INSERT ON member_account_avatars WHEN NEW.version='reject' BEGIN SELECT RAISE(ABORT,'rejected'); END`)
	if err := realms[1].replaceAvatar(7, &domain.Avatar{Version: "reject", MediaType: "image/png", Data: []byte{1}}); err == nil {
		t.Fatal("expected failed content write")
	}
	assertVersion(realms[1], "first")
	if err := realms[1].replaceAvatar(7, nil); err != nil {
		t.Fatal(err)
	}
	if err := realms[1].replaceAvatar(7, nil); err != nil {
		t.Fatal("removal is not idempotent", err)
	}
	if count, err := realms[1].avatars().Count(); err != nil || count != 0 {
		t.Fatalf("removed image count = %d, %v", count, err)
	}
	assertVersion(realms[0], "landlord")
	assertVersion(realms[2], "second")
	for _, status := range []any{nil, ""} {
		p.exec(t, `UPDATE member_users SET status=? WHERE tenant_id=1 AND id=7`, status)
		if err := realms[1].replaceAvatar(7, &domain.Avatar{Version: "legacy", MediaType: "image/png", Data: []byte{1}}); err != nil {
			t.Fatal("legacy active account rejected", err)
		}
		assertVersion(realms[1], "legacy")
	}
	p.exec(t, `UPDATE member_users SET status='inactive' WHERE tenant_id=2 AND id=7`)
	if err := realms[2].replaceAvatar(7, nil); !errors.Is(err, contracts.ErrUserNotFound) {
		t.Fatalf("deactivated mutation = %v", err)
	}
	assertVersion(realms[2], "second")
}
