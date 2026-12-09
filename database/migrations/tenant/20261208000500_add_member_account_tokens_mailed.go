package tenant

import (
	"context"

	"github.com/goravel/framework/contracts/database/schema"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/defender/database/migrations"
)

// AddMemberAccountTokensMailed records with each tenant token whether the
// call that issued it handed it to a delivering mailer (ADR-23 R64.3 §4);
// tokens issued before v0.9.0 read true.
func AddMemberAccountTokensMailed() coredatabase.ScopedMigration {
	return coredatabase.ScopedMigration{Signature: "20261208000500_add_member_account_tokens_mailed", Up: func(ctx context.Context, s schema.Schema) error {
		return migrations.AddTokensMailed(ctx, s, "member_account_tokens")
	}}
}
