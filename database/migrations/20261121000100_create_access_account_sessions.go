package migrations

import (
	"github.com/goravel/framework/contracts/database/schema"

	"github.com/gorazana/core/facades"
)

// CreateAccountSessions adds the per-person session index: active sessions
// and the sign-in history.
type CreateAccountSessions struct{}

func (*CreateAccountSessions) Signature() string {
	return "20261121000100_create_access_account_sessions"
}

func (*CreateAccountSessions) Up() error {
	if facades.Schema().HasTable("account_sessions") {
		return nil
	}
	return facades.Schema().Create("account_sessions", func(table schema.Blueprint) {
		table.String("id", 32)
		table.Primary("id")
		table.UnsignedBigInteger("user_id")
		table.String("device", 100)
		table.String("address", 64)
		table.BigInteger("created_at")
		table.BigInteger("last_seen_at")
		table.BigInteger("ended_at").Nullable()
		table.String("ended_reason", 20).Nullable()
		table.Index("user_id", "created_at").Name("account_sessions_user_index")
	})
}

func (*CreateAccountSessions) Down() error {
	return facades.Schema().DropIfExists("account_sessions")
}
