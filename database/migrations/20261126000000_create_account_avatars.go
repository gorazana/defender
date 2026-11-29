package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
)

type CreateAccountAvatars struct{}

func (*CreateAccountAvatars) Signature() string { return "20261126000000_create_account_avatars" }
func (*CreateAccountAvatars) Up() error         { return CreateAvatarSchema(facades.Schema(), false) }
func (*CreateAccountAvatars) Down() error {
	if err := facades.Schema().DropIfExists("account_avatars"); err != nil {
		return err
	}
	return facades.Schema().Table("users", func(t schema.Blueprint) { t.DropColumn("avatar_version") })
}

// CreateAvatarSchema is shared by the native and tenant migration callbacks.
func CreateAvatarSchema(s schema.Schema, tenant bool) error {
	users, avatars := "users", "account_avatars"
	if tenant {
		users, avatars = "member_users", "member_account_avatars"
	}
	has, err := coredatabase.ColumnExists(s, users, "avatar_version")
	if err != nil {
		return err
	}
	if !has {
		if err := s.Table(users, func(t schema.Blueprint) { t.String("avatar_version", 36).Default("") }); err != nil {
			return err
		}
	}
	if s.HasTable(avatars) {
		return nil
	}
	return s.Create(avatars, func(t schema.Blueprint) {
		if tenant {
			t.UnsignedBigInteger("tenant_id")
		}
		t.UnsignedBigInteger("user_id")
		t.String("version", 36)
		t.String("media_type", 20)
		t.LongText("content_base64")
		if tenant {
			t.Primary("tenant_id", "user_id")
			t.Foreign("tenant_id", "user_id").References("tenant_id", "id").On(users).CascadeOnDelete()
		} else {
			t.Primary("user_id")
			t.Foreign("user_id").References("id").On(users).CascadeOnDelete()
		}
	})
}
