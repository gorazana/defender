package migrations

import (
	"context"

	"github.com/goravel/framework/contracts/database/orm"
	"github.com/goravel/framework/contracts/database/schema"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/facades"
)

// AddAccountTokensMailed records with each installation token whether the
// call that issued it handed it to a delivering mailer (ADR-23 R64.3 §4).
// Every token issued before v0.9.0 was issued to be mailed (R59.7.5), so
// existing rows read true.
type AddAccountTokensMailed struct{}

func (*AddAccountTokensMailed) Signature() string {
	return "20261208000400_add_access_account_tokens_mailed"
}

func (*AddAccountTokensMailed) Up() error {
	return AddTokensMailed(context.Background(), facades.Schema(), "account_tokens")
}

func (*AddAccountTokensMailed) Down() error {
	s := facades.Schema()
	has, err := coredatabase.ColumnExists(s, "account_tokens", "mailed")
	if err != nil || !has {
		return err
	}
	return s.Table("account_tokens", func(table schema.Blueprint) {
		table.DropColumn("mailed")
	})
}

// AddTokensMailed adds mailed (boolean, not null, default false) to table
// and marks every row already there as mailed. It does nothing when the
// table is missing or already has the column, so a rerun changes no row.
// Shared with the tenant migration.
func AddTokensMailed(ctx context.Context, s schema.Schema, table string) error {
	if !s.HasTable(table) {
		return nil
	}
	has, err := coredatabase.ColumnExists(s, table, "mailed")
	if err != nil || has {
		return err
	}
	if err := s.Table(table, func(t schema.Blueprint) {
		t.Boolean("mailed").Default(false)
	}); err != nil {
		return err
	}
	return MarkTokensMailed(s.Orm().WithContext(ctx).Query(), table)
}

// MarkTokensMailed sets mailed on every row of table: run once, right after
// the column is added.
func MarkTokensMailed(q orm.Query, table string) error {
	_, err := q.Table(table).Where("mailed = ?", false).Update("mailed", true)
	return err
}
