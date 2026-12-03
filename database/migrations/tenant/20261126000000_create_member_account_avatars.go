package tenant

import (
	"context"
	"github.com/goravel/framework/contracts/database/schema"
	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/defender/database/migrations"
)

func CreateMemberAccountAvatars() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261126000000_create_member_account_avatars",
		Up:     func(_ context.Context, s schema.Schema) error { return migrations.CreateAvatarSchema(s, true) },
	}
}
