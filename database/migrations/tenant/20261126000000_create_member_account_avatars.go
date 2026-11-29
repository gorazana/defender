package tenant

import (
	"context"
	"github.com/goravel/framework/contracts/database/schema"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/migrations"
)

func CreateMemberAccountAvatars() corecontracts.TenantMigration {
	return corecontracts.TenantMigration{Signature: "20261126000000_create_member_account_avatars",
		Tables: []corecontracts.TenantTableDefinition{{Name: "member_account_avatars", Columns: []string{"tenant_id", "user_id", "version", "media_type", "content_base64"}, PrimaryKey: []string{"tenant_id", "user_id"}}},
		Up:     func(_ context.Context, s schema.Schema) error { return migrations.CreateAvatarSchema(s, true) },
	}
}
